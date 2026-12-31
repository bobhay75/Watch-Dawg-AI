"""Opt-in, fixed destination checks. No proxy, cookies, redirects or credentials."""
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys

ROLES = ("app", "gateway", "control_a", "control_b", "host", "source")
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
OUTCOMES = {"ok", "dns", "pin_changed", "timeout", "refused", "tls", "transport",
            "authorization", "http_error", "redirect", "unknown", "rate_limited"}


def validate(role, spec):
    keys = {"ip", "port"} if role in ("app", "gateway") else {"ip", "name"}
    if role in ("app", "host", "source"):
        keys.add("path")
    if role not in ROLES or not isinstance(spec, dict) or set(spec) != keys:
        raise ValueError("invalid endpoint")
    ip = ipaddress.IPv4Address(spec["ip"])
    if str(ip) != spec["ip"]:
        raise ValueError("literal IPv4 required")
    if "port" in spec:
        if type(spec["port"]) is not int or not 1 <= spec["port"] <= 65535:
            raise ValueError("invalid port")
        if role == "app" and str(ip) != "127.0.0.1":
            raise ValueError("local app only")
        if role == "gateway" and not any(ip in block for block in PRIVATE):
            raise ValueError("private gateway only")
    else:
        name = spec["name"]
        if (not ip.is_global or ip.is_multicast or ip.is_reserved or len(name) > 253
                or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", name)):
            raise ValueError("public hostname and address required")
    if "path" in spec and not re.fullmatch(r"/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/?){0,1}", spec["path"]):
        raise ValueError("single health path only")


def configure(config):
    if not isinstance(config, dict) or not set(config) <= set(ROLES):
        raise ValueError("unknown endpoint")
    addresses, names = set(), set()
    for role, spec in config.items():
        validate(role, spec)
        if "name" in spec:
            # Do not count obvious aliases as a second route. This cannot prove
            # separate ownership, DNS infrastructure, transit or geography.
            address = ipaddress.ip_network(spec["ip"] + "/16", strict=False)
            name = ".".join(spec["name"].split(".")[-2:])
            if address in addresses or name in names:
                raise ValueError("overlapping control or destination")
            addresses.add(address)
            names.add(name)
    return config


def head(stream, host, path):
    request = f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    stream.sendall(request.encode("ascii"))
    with stream.makefile("rb") as reply:
        line = reply.readline(513)
    match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3}) [^\r\n]*\r\n", line)
    if not match or len(line) > 512:
        return "unknown"
    code = int(match[1])
    if code in (401, 403):
        return "authorization"
    if code == 429:
        return "rate_limited"
    if 300 <= code < 400:
        return "redirect"
    return "ok" if 200 <= code < 300 else "http_error"


def sample(role, spec):
    validate(role, spec)
    row = {"result": "unknown"}
    try:
        # Connect exclusively to the configured literal. A name lookup cannot
        # redirect the connection. Record TCP separately even when DNS fails.
        try:
            connection = socket.create_connection((spec["ip"], spec.get("port", 443)), timeout=1.5)
            row["tcp"] = "ok"
        except (TimeoutError, OSError) as exc:
            failure = "timeout" if isinstance(exc, TimeoutError) else "transport"
            if isinstance(exc, ConnectionRefusedError):
                failure = "refused"
            row.update(tcp=failure, result=failure)
            connection = None
        try:
            if "name" in spec:
                try:
                    answers = socket.getaddrinfo(spec["name"] + ".", 443, socket.AF_INET, socket.SOCK_STREAM)
                except socket.gaierror:
                    row.update(dns="dns", result="dns")
                    return row
                if spec["ip"] not in {item[4][0] for item in answers}:
                    row.update(dns="pin_changed", result="pin_changed")
                    return row
                row["dns"] = "ok"
            if connection is None:
                return row
            if role == "gateway":
                row["result"] = "ok"
            elif role == "app":
                row["result"] = head(connection, "127.0.0.1:" + str(spec["port"]), spec["path"])
            else:
                with ssl.create_default_context().wrap_socket(connection, server_hostname=spec["name"]) as tls:
                    row["result"] = head(tls, spec["name"], spec["path"]) if "path" in spec else "ok"
        finally:
            if connection is not None:
                connection.close()
    except TimeoutError:
        row["result"] = "timeout"
    except ssl.SSLError:
        row["result"] = "tls"
    except OSError:
        row["result"] = "transport"
    return row


def probe(role, spec):
    # A process deadline also bounds the OS resolver and slow response lines.
    try:
        raw = subprocess.run([sys.executable, "-B", "-m", "sentinel.local_probes"],
                             input=json.dumps([role, spec]).encode(), stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=5, check=True, env={}).stdout
        row = json.loads(raw)
        if (set(row) <= {"result", "tcp", "dns"} and row["result"] in OUTCOMES
                and all(value in OUTCOMES for value in row.values())):
            return row
    except subprocess.TimeoutExpired:
        return {"result": "timeout"}
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        pass
    return {"result": "unknown"}


if __name__ == "__main__":
    print(json.dumps(sample(*json.loads(sys.stdin.buffer.read(1024)))))
