"""Sign a Watch-Dawg NetGuard policy using an owner-controlled local P-256 key."""

import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile


POLICY_FORMAT = "watch-dawg.netguard.rules.v1"
MAX_POLICY_BYTES = 320 * 1024
P256_PUBLIC_KEY_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
REQUIRED_RULE_FIELDS = {
    "uid", "package", "signer_sha256", "ip_version", "address", "protocol", "port", "allow_in_background",
}
OPTIONAL_RULE_FIELDS = {"dns_names", "require_dns_lease", "require_udp_lease", "require_tcp_lease"}


def base64_text(data):
    return base64.b64encode(data).decode("ascii")


def bounded_integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def canonical_rule(rule, number):
    def require(condition, message):
        if not condition:
            raise ValueError(f"Rule {number}: {message}")

    require(isinstance(rule, dict), "expected a JSON object")
    fields = set(rule)
    require(REQUIRED_RULE_FIELDS <= fields <= REQUIRED_RULE_FIELDS | OPTIONAL_RULE_FIELDS,
            "missing or unknown rule fields")
    require(bounded_integer(rule["uid"], 0, 2**31 - 1), "invalid Android UID")
    require(isinstance(rule["package"], str) and re.fullmatch(r"[A-Za-z0-9_.]{1,255}", rule["package"]),
            "invalid Android package name")
    require(isinstance(rule["signer_sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", rule["signer_sha256"]),
            "signer SHA-256 must contain 64 lowercase hexadecimal digits")
    require(type(rule["ip_version"]) is int and rule["ip_version"] in (4, 6), "invalid IP version")
    require(type(rule["protocol"]) is int and rule["protocol"] in (6, 17), "protocol must be 6 or 17")
    require(bounded_integer(rule["port"], 1, 65535), "invalid port")
    require(type(rule["allow_in_background"]) is bool, "allow_in_background must be boolean")
    address = rule["address"]
    require(isinstance(address, str) and 2 <= len(address) <= 45 and "%" not in address,
            "expected a numeric unicast destination without a scope identifier")
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as invalid:
        raise ValueError(f"Rule {number}: invalid numeric IP destination") from invalid
    require(parsed.version == rule["ip_version"] and not parsed.is_multicast and not parsed.is_unspecified and
            getattr(parsed, "ipv4_mapped", None) is None and str(parsed) != "255.255.255.255",
            "destination must match the IP version and be unicast")

    names = rule.get("dns_names", [])
    dns_lease = rule.get("require_dns_lease", False)
    udp_lease = rule.get("require_udp_lease", False)
    tcp_lease = rule.get("require_tcp_lease", False)
    require(all(type(value) is bool for value in (dns_lease, udp_lease, tcp_lease)),
            "lease requirements must be boolean")
    require(isinstance(names, list) and len(names) <= 16 and all(
        isinstance(name, str) and len(name) <= 253 and re.fullmatch(r"[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*", name)
        for name in names
    ), "invalid DNS names")
    resolver = rule["protocol"] == 17 and rule["port"] == 53
    require(not names or resolver, "DNS names require UDP port 53")
    require(not dns_lease or (names and not rule["allow_in_background"]), "DNS leases require names and foreground access")
    require(not udp_lease or (rule["protocol"] == 17 and not resolver and not rule["allow_in_background"]),
            "UDP leases require a non-DNS UDP destination and foreground access")
    require(not tcp_lease or (rule["protocol"] == 6 and not rule["allow_in_background"]),
            "TCP leases require a TCP destination and foreground access")
    canonical = {key: rule[key] for key in REQUIRED_RULE_FIELDS}
    if names:
        canonical["dns_names"] = sorted(set(names))
    if dns_lease:
        canonical["require_dns_lease"] = True
    if udp_lease:
        canonical["require_udp_lease"] = True
    if tcp_lease:
        canonical["require_tcp_lease"] = True
    return canonical


def unique_fields(pairs):
    item = {}
    for key, value in pairs:
        if key in item:
            raise ValueError("Duplicate field in input JSON")
        item[key] = value
    return item


def read_policy(path):
    with path.open("rb") as stream:
        source = stream.read(MAX_POLICY_BYTES + 1)
    if len(source) > MAX_POLICY_BYTES:
        raise ValueError("Input policy is too large")
    config = json.loads(source, object_pairs_hook=unique_fields)
    if not isinstance(config, dict) or set(config) != {"revision", "rules"}:
        raise ValueError("Expected a policy object with revision and rules")
    revision = config["revision"]
    rules = config["rules"]
    if not bounded_integer(revision, 1, 2**63 - 1) or not isinstance(rules, list) or len(rules) > 512:
        raise ValueError("Invalid policy revision or rule count")
    payload = json.dumps({
        "format": POLICY_FORMAT,
        "revision": revision,
        "rules": [canonical_rule(rule, number) for number, rule in enumerate(rules, start=1)],
    }, separators=(",", ":"), sort_keys=True).encode("ascii")
    if len(payload) > MAX_POLICY_BYTES:
        raise ValueError("Canonical policy is too large")
    return payload


def sign_policy(key, payload):
    public_der = subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
        stdout=subprocess.PIPE, check=True,
    ).stdout
    if len(public_der) != 91 or not public_der.startswith(P256_PUBLIC_KEY_PREFIX):
        raise ValueError("Use a P-256 private key with an uncompressed public point")
    signature = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key)],
        input=payload, stdout=subprocess.PIPE, check=True,
    ).stdout
    if not 1 <= len(signature) <= 144:
        raise ValueError("Invalid signature size")
    with tempfile.TemporaryDirectory(prefix="netguard-sign-") as temporary:
        public_key = Path(temporary) / "public.der"
        signed = Path(temporary) / "policy.der"
        public_key.write_bytes(public_der)
        signed.write_bytes(signature)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(public_key), "-keyform", "DER", "-signature", str(signed)],
            input=payload, stdout=subprocess.DEVNULL, check=True,
        )
    return {
        "signer_public_key": base64_text(public_der),
        "signer_sha256": hashlib.sha256(public_der).hexdigest(),
        "policy_sha256": hashlib.sha256(payload).hexdigest(),
        "policy_json": payload.decode("ascii"),
        "signature": base64_text(signature),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path, help="unsigned JSON containing revision and rules")
    parser.add_argument("--key", type=Path, required=True, help="local private P-256 PEM key")
    args = parser.parse_args()
    try:
        print(json.dumps(sign_policy(args.key, read_policy(args.policy)), indent=2))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Could not sign NetGuard policy: {error}\n")


if __name__ == "__main__":
    main()
