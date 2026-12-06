"""Echo fixed fixture probes on the Android emulator host's loopback interface."""

import socket
import sys
from pathlib import Path


result_dir = Path(sys.argv[1])
probes = {
    b"NETGUARD-BEFORE": "before",
    b"NETGUARD-ACTIVE": "active",
    b"NETGUARD-AFTER": "after",
    b"NETGUARD-FORWARDED": "forwarded",
    b"NETGUARD-REVOKED": "revoked",
    b"NETGUARD-LEASE": "leased",
    b"NETGUARD-EXPIRED": "expired",
}
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
    listener.bind(("127.0.0.1", 51883))
    (result_dir / "ready").touch()
    while True:
        packet, peer = listener.recvfrom(64)
        phase = probes.get(packet)
        if phase is not None:
            (result_dir / phase).touch()
            if phase in {"before", "active", "after"}:
                listener.sendto(packet, peer)
            elif phase == "forwarded":
                listener.sendto(b"NETGUARD-RETURN", peer)
            elif phase == "leased":
                listener.sendto(b"NETGUARD-LEASE-RETURN", peer)
