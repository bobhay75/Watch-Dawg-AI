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

def datagram(source, target, client_port, payload):
    src, dst = ip_address(source).packed, ip_address(target).packed
    length = 8 + len(payload)
    body = pack("!4H", client_port, 5300, length, 0) + payload
    pseudo = src + dst + (pack("!BBH", 0, 17, length) if len(src) == 4 else pack("!I3xB", length, 17))
    body = body[:6] + pack("!H", checksum(pseudo + body) or 65535) + payload
    if len(src) == 4:
        header = pack("!BBHHHBBH4s4s", 0x45, 0, len(body) + 20, 1, 0, 64, 17, 0, src, dst)
        return header[:10] + pack("!H", checksum(header)) + header[12:] + body
    return pack("!IHBB16s16s", 0x60000000, len(body), 17, 64, src, dst) + body

def exact(stream, n):
    b = b""
    while len(b) < n:
        more = stream.recv(n - len(b))
        if not more:
            raise EOFError("truncated SOCKS handshake")
        b += more
    return b

def handle(stream):
    with stream, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        stream.settimeout(8)
        _, count = exact(stream, 2)
        assert 0 in exact(stream, count)
        stream.sendall(bytes((5, 0)))
        version, command, reserved, address_type = exact(stream, 4)
        assert (version, command, reserved) == (5, 3, 0)
        exact(stream, {1: 4, 4: 16}[address_type] + 2)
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
        for _ in range(2):
            con, _ = server.accept()
            handle(con)
    except Exception as exc:
        errors.append(exc)

errors, handled, codes = [], set(), []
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
            fixture.join(2)
            assert not errors, errors
            assert handled == {"198.51.100.7", "2001:db8::7"}
        finally:
            native.hev_socks5_tunnel_quit()
            worker.join(3)
        assert codes == [0], codes
        print("Native worker stopped and joined cleanly")
