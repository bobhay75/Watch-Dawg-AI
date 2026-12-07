"""Respond to test datagrams on the Android emulator host loopback interface."""

import socket
import sys
from pathlib import Path
from threading import Thread
from time import monotonic, sleep


result_dir = Path(sys.argv[1])
dns_query = bytes.fromhex("4e460100000100000000000007") + b"fixture\x07invalid\x00\x00\x01\x00\x01"
dns_reply = dns_query[:2] + bytes.fromhex("81800001000100000000") + dns_query[12:] + bytes.fromhex(
    "c00c000100010000001e0004c0000201"
)
probes = {
    dns_query: "dns-ipv4",
    dns_query[:1] + b"\x45" + dns_query[2:]: "dns-ipv4-before-lease",
    dns_query[:1] + b"\x44" + dns_query[2:]: "dns-ipv4-after-lease",
    b"NETGUARD-BEFORE": "before",
    b"NETGUARD-MANAGED-BEFORE": "managed-before",
    b"NETGUARD-MANAGED-ACTIVE": "managed-active",
    b"NETGUARD-MANAGED-AFTER": "managed-after",
    b"NETGUARD-ACTIVE": "active",
    b"NETGUARD-WIFI-LOST": "wifi-lost",
    b"NETGUARD-WIFI-RESTORED": "wifi-restored",
    b"NETGUARD-AFTER": "after",
    b"NETGUARD-FORWARDED": "forwarded",
    b"NETGUARD-RESTART-FORWARDED": "restart-forwarded",
    b"NETGUARD-REVOKED": "revoked",
    b"NETGUARD-LEASE": "leased",
    b"NETGUARD-LEASE-PEER": "leased-peer",
    b"NETGUARD-SURVIVOR": "survivor",
    b"NETGUARD-FLOW-REVOKED": "flow-revoked",
    b"NETGUARD-EXPIRED": "expired",
    b"NETGUARD-EXPIRED-PEER": "expired-peer",
    b"NETGUARD-SCREEN-OFF": "screen-off",
    b"NETGUARD-SCREEN-OFF-PEER": "screen-off-peer",
    b"NETGUARD-UPSTREAM-REVOKED": "upstream-revoked",
    b"NETGUARD-UPSTREAM-REVOKED-PEER": "upstream-revoked-peer",
    b"NETGUARD-UPSTREAM-ARRIVAL-REVOKED": "upstream-arrival-revoked",
    b"NETGUARD-POLICY-REJECTED": "policy-rejected",
    b"NETGUARD-POLICY-RECOVERED-NO-LEASE": "policy-recovered-no-lease",
}


def observe_owner_dns(listener):
    approved = dns_query
    denied = approved.replace(b"fixture", b"blocked")
    mismatched = b"\x4e\x49" + approved[2:]
    while True:
        packet, peer = listener.recvfrom(513)
        if packet == approved:
            (result_dir / "owner-dns-approved").touch()
            listener.sendto(dns_reply, peer)
        elif packet == denied:
            (result_dir / "owner-dns-denied").touch()
        elif packet == mismatched:
            (result_dir / "owner-dns-mismatched").touch()
            listener.sendto(dns_reply, peer)


def observe_denied_port(listener):
    while True:
        packet, peer = listener.recvfrom(65)
        if len(packet) == 32 and packet.startswith(b"WATCHDAWG-DROP1:"):
            (result_dir / "owner-vpn-dashboard-denied-leak").touch()
            listener.sendto(packet, peer)


def reply_parallel(listener, exchanges):
    # Give the emulator time to submit a third flow while the first two are outstanding.
    sleep(0.12)
    (result_dir / "owner-vpn-parallel-udp").touch()
    for payload, address, _ in exchanges:
        listener.sendto(payload, address)


def reply_after_owner_lease(listener, payload, peer):
    sleep(4)
    listener.sendto(payload, peer)
    (result_dir / "owner-vpn-lease-late-reply").touch()


def observe_tcp(listener, prefix, send_reply=True):
    accepts = 0
    while True:
        connection, _ = listener.accept()
        with connection:
            accepts += 1
            (result_dir / f"{prefix}-accepts").write_text(str(accepts), encoding="ascii")
            connection.settimeout(10)
            try:
                with connection.makefile("rb") as stream:
                    if stream.read(len(b"NETGUARD-TCP")) != b"NETGUARD-TCP":
                        continue
                    (result_dir / f"{prefix}-forwarded").touch()
                    started = monotonic()
                    if send_reply:
                        connection.sendall(b"NETGUARD-TCP-RETURN")
                    if stream.read(1) == b"":
                        (result_dir / f"{prefix}-closed").touch()
                        elapsed_ms = round((monotonic() - started) * 1000)
                        (result_dir / f"{prefix}-close-ms").write_text(str(elapsed_ms), encoding="ascii")
            except OSError:
                continue


def signal_revoke_request(listener):
    while True:
        connection, _ = listener.accept()
        with connection:
            deadline = monotonic() + 2
            received = result_dir / "owner-tcp-revoke-host-forwarded"
            while not received.is_file() and monotonic() < deadline:
                sleep(0.02)
            try:
                connection.sendall(b"1" if received.is_file() else b"0")
            except OSError:
                pass


with (
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener,
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns_listener,
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as denied_listener,
    socket.socket() as tcp_listener,
    socket.socket() as owner_tcp_listener,
    socket.socket() as owner_tcp_revoke_listener,
    socket.socket() as owner_tcp_revoke_signal,
    socket.socket() as owner_tcp_expiry_listener,
):
    dns_listener.bind(("127.0.0.1", 53))
    listener.bind(("127.0.0.1", 51883))
    denied_listener.bind(("127.0.0.1", 25183))
    for server, port, prefix, send_reply in (
        (tcp_listener, 51884, "tcp-host", True),
        (owner_tcp_listener, 51885, "owner-tcp-host", True),
        (owner_tcp_revoke_listener, 51886, "owner-tcp-revoke-host", False),
        (owner_tcp_expiry_listener, 51888, "owner-tcp-expiry-host", False),
    ):
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", port))
        server.listen(2)
        Thread(target=observe_tcp, args=(server, prefix, send_reply), daemon=True).start()
    Thread(target=observe_denied_port, args=(denied_listener,), daemon=True).start()
    Thread(target=observe_owner_dns, args=(dns_listener,), daemon=True).start()
    owner_tcp_revoke_signal.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    owner_tcp_revoke_signal.bind(("127.0.0.1", 51887))
    owner_tcp_revoke_signal.listen(1)
    Thread(target=signal_revoke_request, args=(owner_tcp_revoke_signal,), daemon=True).start()
    (result_dir / "ready").touch()
    parallel = {}
    while True:
        packet, peer = listener.recvfrom(65)
        if len(packet) in (38, 39) and packet[0] == 0:
            now = monotonic()
            parallel = {size: entry for size, entry in parallel.items() if now - entry[2] < 0.3}
            parallel[len(packet)] = (packet, peer, now)
            if len(parallel) == 2 and len({entry[1] for entry in parallel.values()}) == 2:
                Thread(target=reply_parallel, args=(listener, tuple(parallel.values())), daemon=True).start()
                parallel.clear()
            continue
        binary_phase = {
            32: "binary-udp",
            33: "owner-vpn-udp",
            34: "owner-vpn-deadbolt",
            35: "owner-vpn-recovered",
            36: "owner-vpn-upstream-lost",
            37: "owner-vpn-upstream-restored",
            40: "owner-vpn-capacity-leak",
            41: "owner-vpn-before-lease",
            42: "owner-vpn-after-lease",
        }.get(len(packet))
        if len(packet) == 32 and packet.startswith(b"WATCHDAWG-UDP-1:"):
            (result_dir / "owner-vpn-dashboard-probe").touch()
            listener.sendto(packet, peer)
            continue
        if len(packet) == 32 and packet.startswith(b"WATCHDAWG-LEASE:"):
            observed = result_dir / "owner-vpn-leased-probe"
            if observed.exists():
                cancellation = result_dir / "owner-vpn-lease-cancellation"
                expiry = result_dir / "owner-vpn-lease-expiry"
                if not cancellation.exists():
                    cancellation.touch()
                elif not expiry.exists():
                    expiry.touch()
                    Thread(target=reply_after_owner_lease, args=(listener, packet, peer), daemon=True).start()
            else:
                observed.touch()
                listener.sendto(packet, peer)
            continue
        if binary_phase and packet[0] == 0:
            (result_dir / binary_phase).touch()
            listener.sendto(packet, peer)
            continue
        phase = probes.get(packet)
        if phase is not None:
            if phase in {"leased", "leased-peer", "survivor"}:
                # Keep the first relay's port for the selective-revocation comparison.
                # Later leases intentionally allocate new protected sockets after cleanup.
                evidence = result_dir / phase
                if not evidence.exists():
                    evidence.write_text(str(peer[1]), encoding="ascii")
            else:
                (result_dir / phase).touch()
            if phase in {"before", "active", "after", "managed-before", "managed-active",
                         "managed-after", "wifi-lost", "wifi-restored"}:
                listener.sendto(packet, peer)
            elif phase == "forwarded":
                listener.sendto(b"NETGUARD-RETURN", peer)
            elif phase == "restart-forwarded":
                listener.sendto(b"NETGUARD-RESTART-RETURN", peer)
            elif phase == "dns-ipv4":
                listener.sendto(dns_reply, peer)
            elif phase == "leased":
                listener.sendto(b"NETGUARD-LEASE-RETURN", peer)
            elif phase == "leased-peer":
                listener.sendto(b"NETGUARD-PEER-RETURN", peer)
            elif phase == "survivor":
                listener.sendto(b"NETGUARD-SURVIVOR-RETURN", peer)
