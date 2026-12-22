"""Offline fixtures using only documentation ranges and fictitious hostnames."""
import hashlib
import json
import unittest
from watch_dawg_defense import importers as adapter
parse_logs = adapter.parse_logs

SSH = (b"2026-12-21T22:32:10.987654-06:00 demo sshd[25]: Accepted publickey "
       b"for tech from 192.0.2.2 port 5555 ssh2: OMIT-KEY")
FAIL = (b"2026-12-22T04:30:01Z demo sshd-session[151]: Failed password for "
        b"invalid user visitor from 2001:db8::8 port 4231 ssh2")
FLOW = {"ts": 1.123456, "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.12",
        "orig_bytes": 310, "resp_bytes": 95, "local_orig": True, "uid": "OMIT-UID"}


def flow(**overrides):
    return json.dumps({**FLOW, **overrides}).encode()


class ImportTests(unittest.TestCase):
    def test_auth_fields_and_redaction(self):
        raw = b"\xef\xbb\xbf" + SSH + b"\r\n\r\nother service\n" + FAIL + b"\n"
        out = parse_logs("openssh", raw, host="owner-host")
        self.assertEqual((out["skipped"], out["lines"]), (2, 4))
        self.assertEqual(out["source_sha256"], hashlib.sha256(raw).hexdigest())
        a, b = out["events"]
        self.assertEqual(a, {"id": a["id"], "ts": "2026-12-22T04:32:10.987654Z",
                             "kind": "auth", "actor": "tech", "host": "owner-host",
                             "outcome": "success", "peer": "192.0.2.2", "source_line": 1})
        self.assertEqual((b["ts"], b["outcome"], b["peer"], b["actor"], b["source_line"]),
                         ("2026-12-22T04:30:01Z", "failure", "2001:db8::8", "visitor", 4))
        self.assertNotIn("OMIT-KEY", str(out))

    def test_single_machine_tag_optional(self):
        raw = SSH.replace(b"demo sshd[25]", b"sshd")
        self.assertEqual(len(parse_logs("openssh", raw, host="label")["events"]), 1)

    def test_ids_bound_to_export_alias_line(self):
        raw = SSH + b"\n" + SSH
        out = parse_logs("openssh", raw, host="a")
        self.assertEqual(out, parse_logs("openssh", raw, host="a"))
        ids = [e["id"] for e in out["events"]]
        self.assertEqual(len(set(ids)), 2)
        for value in ids:
            self.assertRegex(value, r"^\S+$")
        self.assertNotIn(parse_logs("openssh", raw, host="b")["events"][0]["id"], ids)
        self.assertNotIn(parse_logs("openssh", SSH, host="a")["events"][0]["id"], ids)

    def test_zeek_orientation_and_omissions(self):
        raw = b"\n".join([flow(local_orig=False), flow(), flow(orig_bytes=None),
                             flow(ts=0, orig_bytes=0, resp_bytes=0)])
        out = parse_logs("zeek", raw, host="source-a")
        self.assertEqual((out["lines"], out["skipped"]), (4, 2))
        a, b = out["events"]
        self.assertEqual(a, {"id": a["id"], "ts": "1970-01-01T00:00:01.123456Z",
                             "kind": "flow", "host": "source-a", "source_line": 2,
                             "peer": "198.51.100.12", "bytes_out": 310,
                             "bytes_in": 95, "connections": 1})
        self.assertEqual((b["bytes_in"], b["bytes_out"]), (0, 0))
        self.assertNotIn("OMIT-UID", str(out))

    def test_zeek_prefiltered_no_local_flag(self):
        obj = dict(FLOW)
        del obj["local_orig"]
        out = parse_logs("zeek", json.dumps(obj).encode(), host="alias")
        self.assertEqual(out["events"][0]["host"], "alias")

    def test_mixed_sources_rejected(self):
        for kind, raw in [("zeek", flow() + b"\n" + flow(**{"id.orig_h": "192.0.2.8"})),
                          ("openssh", SSH + b"\n" + FAIL.replace(b"demo", b"second"))]:
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "mixed source hosts on line 2"):
                parse_logs(kind, raw, host="alias")

    def test_strict_redacted_errors(self):
        for raw in [b"OMIT-UID", b"\xff", b'{"key":3,"key":4}', b"null", b"{}",
                    flow(ts=float("nan")), flow(ts=-1), flow(local_orig=1),
                    flow(orig_bytes=-1), flow(resp_bytes=False), flow(ts="now"),
                    flow(**{"id.resp_h": "OMIT-UID"}), flow(ts=253402300800)]:
            with self.subTest(size=len(raw)), self.assertRaisesRegex(
                    ValueError, "^invalid zeek record on line 2$"):
                parse_logs("zeek", flow() + b"\n" + raw, host="source")

    def test_bad_auth_data(self):
        for raw in [SSH.replace(b"-06:00", b""), SSH.replace(b"5555", b"65536"),
                    SSH.replace(b"192.0.2.2", b"invalid"), SSH + b"\x00"]:
            with self.subTest(size=len(raw)), self.assertRaisesRegex(
                    ValueError, "^invalid openssh record on line 1$"):
                parse_logs("openssh", raw, host="label")

    def test_limits(self):
        for raw in [b"x" * (adapter.MAX_BYTES + 1), b"x" * (adapter.MAX_LINE_BYTES + 1),
                    b"\n" * (adapter.MAX_LINES + 1), "text"]:
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                parse_logs("openssh", raw, host="owner")

    def test_empty_and_bad_parameters(self):
        self.assertEqual(parse_logs("openssh", b"", host="test")["lines"], 0)
        for fmt, host in [("missing", "test"), ("zeek", "bad\nhost"), ("openssh", "")]:
            with self.subTest(fmt=fmt), self.assertRaises(ValueError):
                parse_logs(fmt, b"", host=host)


if __name__ == "__main__":
    unittest.main()
