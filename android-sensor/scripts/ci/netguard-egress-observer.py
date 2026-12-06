"""Echo fixed fixture probes on the Android emulator host's loopback interface."""

import socket
import sys
from pathlib import Path


result_dir = Path(sys.argv[1])
probes = {
    b"NETGUARD-BEFORE": "before",
    b"NETGUARD-MANAGED-BEFORE": "managed-before",
    b"NETGUARD-MANAGED-ACTIVE": "managed-active",
    b"NETGUARD-MANAGED-AFTER": "managed-after",
    b"NETGUARD-ACTIVE": "active",
    b"NETGUARD-WIFI-LOST": "wifi-lost",
    b"NETGUARD-WIFI-RESTORED": "wifi-restored",
    b"NETGUARD-AFTER": "after",
    b"NETGUARD-FORWARDED": "forwarded",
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
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
    listener.bind(("127.0.0.1", 51883))
    (result_dir / "ready").touch()
    while True:
        packet, peer = listener.recvfrom(64)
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
            elif phase == "leased":
                listener.sendto(b"NETGUARD-LEASE-RETURN", peer)
            elif phase == "leased-peer":
                listener.sendto(b"NETGUARD-PEER-RETURN", peer)
            elif phase == "survivor":
                listener.sendto(b"NETGUARD-SURVIVOR-RETURN", peer)
