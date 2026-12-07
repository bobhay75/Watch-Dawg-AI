"""Echo one synthetic Watch-Dawg VPN probe at a named local test address."""

import argparse
import ipaddress
import json
import socket
import time


PREFIX = b"WATCHDAWG-UDP-1:"
PROBE_SIZE = len(PREFIX) + 16


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", type=ipaddress.ip_address, help="local unicast address on the authorized test host")
    parser.add_argument("port", type=int, help="UDP port permitted by the signed policy")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--expect-absent", action="store_true", help="check for a leaked denied-port probe")
    mode.add_argument("--lease", action="store_true", help="echo an owner-approved synthetic VPN lease probe")
    mode.add_argument("--hold-lease", action="store_true", help="observe a lease probe without replying")
    mode.add_argument("--late-lease", action="store_true", help="echo a lease probe after its three-second maximum")
    parser.add_argument("--timeout", type=int, default=120, help="seconds to wait for the test")
    args = parser.parse_args()
    address = args.address
    if address.is_unspecified or address.is_multicast or str(address) == "255.255.255.255":
        parser.error("Provide an explicit unicast bind address")
    if not 1 <= args.port <= 65535 or not 1 <= args.timeout <= 600:
        parser.error("Provide a valid UDP port and a timeout of 1 to 600 seconds")

    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    prefix = b"WATCHDAWG-DROP1:" if args.expect_absent else PREFIX
    if args.lease or args.hold_lease or args.late_lease:
        prefix = b"WATCHDAWG-LEASE:"
    respond = not (args.expect_absent or args.hold_lease)
    reply_delay = 4 if args.late_lease else 0
    deadline = time.monotonic() + args.timeout
    with socket.socket(family, socket.SOCK_DGRAM) as listener:
        listener.bind((str(address), args.port))
        while time.monotonic() < deadline:
            listener.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                probe, sender = listener.recvfrom(PROBE_SIZE + 1)
            except TimeoutError:
                break
            if len(probe) == PROBE_SIZE and probe.startswith(prefix):
                if reply_delay:
                    time.sleep(reply_delay)
                if respond:
                    listener.sendto(probe, sender)
                print(json.dumps({
                    "observed": True, "responded": respond, "synthetic_payload_bytes": PROBE_SIZE,
                    **({"reply_delay_seconds": reply_delay} if reply_delay else {}),
                }))
                return 1 if args.expect_absent else 0
    print(json.dumps({"observed": False, "responded": False, "observation_seconds": args.timeout}))
    return 0 if args.expect_absent else 1


if __name__ == "__main__":
    raise SystemExit(main())
