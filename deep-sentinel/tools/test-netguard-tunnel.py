"""Linux-only smoke test of the pinned HEV tunnel library without a system VPN."""
import argparse
import ctypes
from ipaddress import ip_address
import socket
from struct import pack, unpack
from threading import Thread

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("library", help="Path to the Linux libhev-socks5-tunnel.so")
args = parser.parse_args()
native = ctypes.CDLL(args.library)
start = native.hev_socks5_tunnel_main_from_str
start.argtypes = [ctypes.c_char_p, ctypes.c_uint, ctypes.c_int]
start.restype = ctypes.c_int
native.hev_socks5_tunnel_quit.restype = None

def checksum(data):
    data += b"\0" if len(data) % 2 else b""
    acc = sum(unpack(f"!{len(data) // 2}H", data))
    while acc >> 16:
        acc = (acc >> 16) + (acc & 65535)
    return (~acc) & 65535

def ip_packet(source, target, protocol, body):
    src, dst = ip_address(source).packed, ip_address(target).packed
    length = len(body)
    pseudo = src + dst + (pack("!BBH", 0, protocol, length) if len(src) == 4
                          else pack("!I3xB", length, protocol))
    checksum_offset = 6 if protocol == 17 else 16
    body = (body[:checksum_offset] + pack("!H", checksum(pseudo + body) or 65535)
            + body[checksum_offset + 2:])
    if len(src) == 4:
        header = pack("!BBHHHBBH4s4s", 0x45, 0, length + 20, 1, 0, 64, protocol, 0, src, dst)
        return header[:10] + pack("!H", checksum(header)) + header[12:] + body
    return pack("!IHBB16s16s", 0x60000000, length, protocol, 64, src, dst) + body

def datagram(source, target, client_port, payload):
    return ip_packet(source, target, 17, pack("!4H", client_port, 5300, 8 + len(payload), 0) + payload)

TCP_PAYLOAD = b"fixture-tcp-request"
TCP_RESPONSE = b"fixture-tcp-response"

def tcp_segment(source, target, client_port, sequence, acknowledgment, flags, payload=b""):
    header = pack("!HHIIBBHHH", client_port, 5301, sequence, acknowledgment, 0x50, flags, 8192, 0, 0)
    return ip_packet(source, target, 6, header + payload)

def read_tcp_segment(peer, source, target, client_port):
    src, dst = ip_address(source), ip_address(target)
    if src.version == 4:
        header_length, address_offset, protocol_offset = 20, 12, 9
    else:
        header_length, address_offset, protocol_offset = 40, 8, 6
    for _ in range(8):
        packet = peer.recv(2048)
        if (len(packet) >= header_length + 20 and packet[0] >> 4 == src.version
                and packet[protocol_offset] == 6
                and packet[address_offset:header_length] == dst.packed + src.packed
                and unpack("!HH", packet[header_length:header_length + 4]) == (5301, client_port)):
            return packet[header_length:]
    raise AssertionError("TCP fixture did not observe the expected flow")

def tcp_round_trip(peer, source, target, client_port, rejected=False):
    sequence = 1000
    peer.send(tcp_segment(source, target, client_port, sequence, 0, 0x02))
    response = read_tcp_segment(peer, source, target, client_port)
    remote_seq, ack = unpack("!II", response[4:12])
    assert response[13] & 0x12 == 0x12 and ack == sequence + 1
    remote_seq = (remote_seq + 1) % (1 << 32)
    peer.send(tcp_segment(source, target, client_port, ack, remote_seq, 0x10))
    peer.send(tcp_segment(source, target, client_port, ack, remote_seq, 0x18, TCP_PAYLOAD))
    for _ in range(8):
        response = read_tcp_segment(peer, source, target, client_port)
        data = response[(response[12] >> 4) * 4:]
        if rejected:
            assert not data, "Denied SOCKS connection returned TCP payload"
            if response[13] & 0x01:
                fin_sequence = unpack("!I", response[4:8])[0]
                peer.send(tcp_segment(source, target, client_port, ack + len(TCP_PAYLOAD),
                                      (fin_sequence + 1) % (1 << 32), 0x10))
                return
            if response[13] & 0x04:
                return
            continue
        if data:
            assert data == TCP_RESPONSE
            peer.send(tcp_segment(source, target, client_port, ack + len(TCP_PAYLOAD),
                                  (remote_seq + len(data)) % (1 << 32), 0x10))
            return
    raise AssertionError("TCP fixture did not receive its response")

def exact(stream, n):
    b = b""
    while len(b) < n:
        more = stream.recv(n - len(b))
        if not more:
            raise EOFError("truncated SOCKS handshake")
        b += more
    return b

def handle(stream, reject_tcp=False):
    with stream, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        stream.settimeout(8)
        _, count = exact(stream, 2)
        assert 0 in exact(stream, count)
        stream.sendall(bytes((5, 0)))
        version, command, reserved, address_type = exact(stream, 4)
        assert version == 5 and reserved == 0
        address_length = {1: 4, 4: 16}[address_type]
        address = str(ip_address(exact(stream, address_length)))
        destination_port = unpack("!H", exact(stream, 2))[0]
        if command == 1:
            assert address in {"198.51.100.7", "2001:db8::7"} and destination_port == 5301
            if reject_tcp:
                stream.sendall(bytes((5, 2, 0, 1, 127, 0, 0, 1, 0, 0)))
                try:
                    assert stream.recv(1) == b"", "Denied SOCKS connection received application payload"
                except ConnectionResetError:
                    pass
                handled_rejected.add(address)
                return
            stream.sendall(bytes((5, 0, 0, 1, 127, 0, 0, 1, 0, 0)))
            assert exact(stream, len(TCP_PAYLOAD)) == TCP_PAYLOAD
            stream.sendall(TCP_RESPONSE)
            handled_tcp.add(address)
            return
        assert command == 3
        relay.bind(("127.0.0.1", 0))
        relay.settimeout(8)
        stream.sendall(bytes((5,0,0,1,127,0,0,1)) + pack("!H", relay.getsockname()[1]))
        data, peer = relay.recvfrom(256)
        assert data[:3] == b"\0\0\0"
        length = {1: 4, 4: 16}[data[3]]
        dst = str(ip_address(data[4:4+length]))
        port = unpack("!H", data[4+length:6+length])[0]
        payload = data[6+length:]
        assert port == 5300 and payload == b"watchdawg-vpn-fixture"
        assert dst in {"198.51.100.7", "2001:db8::7"}
        handled.add(dst)
        relay.sendto(data[:6+length] + b"fixture-response", peer)

def accept():
    try:
        for index in range(6):
            con, _ = server.accept()
            handle(con, reject_tcp=index >= 4)
    except Exception as exc:
        errors.append(exc)

errors, handled, codes = [], set(), []
handled_tcp = set()
handled_rejected = set()
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.bind(("127.0.0.1", 0))
    server.listen()
    server.settimeout(8)
    tun, peer = socket.socketpair(type=socket.SOCK_DGRAM)
    with tun, peer:
        peer.settimeout(8)
        config = f"""tunnel:
  mtu: 1500
  ipv4: 198.18.0.1
  ipv6: 'fd00::1'
socks5:
  port: {server.getsockname()[1]}
  address: 127.0.0.1
  udp: 'udp'
misc:
  log-level: error
  connect-timeout: 3000
""".encode()
        worker = Thread(target=lambda: codes.append(start(config, len(config), tun.fileno())), daemon=True)
        fixture = Thread(target=accept, daemon=True)
        fixture.start()
        worker.start()
        try:
            for source, target, port in [
                    ("198.18.0.1", "198.51.100.7", 30001),
                    ("fd00::1", "2001:db8::7", 30002)]:
                peer.send(datagram(source, target, port, b"watchdawg-vpn-fixture"))
                response = peer.recv(2048)
                assert response[0] >> 4 == ip_address(source).version
                if ip_address(source).version == 4:
                    header_length, addresses = 20, (response[12:16], response[16:20])
                else:
                    header_length, addresses = 40, (response[8:24], response[24:40])
                assert addresses == (ip_address(target).packed, ip_address(source).packed)
                assert response[header_length + 8:] == b"fixture-response"
                assert unpack("!HH", response[header_length:header_length + 4]) == (5300, port)
                print(f"{target}: UDP loopback fixture received a valid return packet")
            for source, target, port in [
                    ("198.18.0.1", "198.51.100.7", 30011),
                    ("fd00::1", "2001:db8::7", 30012)]:
                tcp_round_trip(peer, source, target, port)
                print(f"{target}: TCP loopback fixture received a valid return segment")
            for source, target, port in [
                    ("198.18.0.1", "198.51.100.7", 30013),
                    ("fd00::1", "2001:db8::7", 30014)]:
                tcp_round_trip(peer, source, target, port, rejected=True)
                print(f"{target}: TCP flow closed when the loopback SOCKS peer denied it")
            fixture.join(2)
            assert not errors, errors
            assert handled == {"198.51.100.7", "2001:db8::7"}
            assert handled_tcp == handled
            assert handled_rejected == handled
        finally:
            native.hev_socks5_tunnel_quit()
            worker.join(3)
        assert codes == [0], codes
        print("Native worker stopped and joined cleanly")
