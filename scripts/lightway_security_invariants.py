#!/usr/bin/env python3
"""Offline Lightway source-security invariants. NOT vulnerability proof.

Run: python3 scripts/lightway_security_invariants.py /tmp/lightway
Fails closed when the upstream source layout or known invariants change.
"""
from pathlib import Path
import json
import sys

root = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/lightway")
source = root / "lightway-core/src/connection.rs"
if not source.is_file():
    sys.exit(f"Missing upstream source: {source}")
code = source.read_text(encoding="utf-8")

def body(name):
    start = code.find("fn " + name + "(")
    if start < 0:
        raise AssertionError(f"Unable to locate {name}")
    opening = code.find("{", start)
    if opening < 0:
        raise AssertionError(f"No body for {name}")
    depth = 0
    for idx in range(opening, len(code)):
        if code[idx] == "{":
            depth += 1
        elif code[idx] == "}":
            depth -= 1
            if depth == 0:
                return code[opening:idx + 1]
    raise AssertionError(f"Unbalanced braces for {name}")

checks = {}
auth = body("handle_auth_request")
checks["server_authorization_precedes_online"] = (
    "auth.authorize(" in auth
    and "ServerAuthResult::Granted" in auth
    and "ServerAuthResult::Denied" in auth
    and "self.set_state(State::Online)" in auth
    and auth.index("auth.authorize(") < auth.index("self.set_state(State::Online)")
)
for name in ("handle_outside_data_packet", "handle_outside_data_fragment"):
    part = body(name)
    checks[name + "_requires_online"] = (
        "matches!(self.state, State::Online)" in part
        and "ConnectionError::InvalidState" in part
        and part.index("ConnectionError::InvalidState") < (
            part.index("self.handle_outside_data_bytes") if name.endswith("packet")
            else part.index("self.fragment_map.add_fragment")
        )
    )
messages = body("handle_messages")
checks["session_header_adoption_after_verified_record"] = (
    "self.transport.read(" in messages
    and "if read > 0" in messages
    and "self.update_session_id(session.take())" in messages
    and messages.index("self.transport.read(") < messages.index("self.update_session_id(session.take())")
)
result = {"kind": "static_source_invariants_not_exploit_proof",
          "checks": checks, "passed": sum(checks.values()), "total": len(checks)}
print(json.dumps(result, indent=2, sort_keys=True))
if not all(checks.values()):
    sys.exit("Security source invariant changed; manual review necessary")
