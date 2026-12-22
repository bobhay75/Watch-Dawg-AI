"""Local POSIX permission hardening tests using disposable, owned files."""

from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from watch_dawg_defense.remediation import MAX_REPORT_BYTES, secure_report


def report(value="café", schema="watch-dawg/defense-v1"):
    obj = {"schema": schema, "findings": [{"summary": value}]}
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                           allow_nan=False, ensure_ascii=False).encode()
    obj["receipt_sha256"] = sha256(canonical).hexdigest()
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode()


@unittest.skipUnless(os.name == "posix", "requires POSIX permission bits")
class SecureReportTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.path = self.root / "report.json"
        self.path.write_bytes(report())
        self.path.chmod(0o664)

    def mode(self):
        return stat.S_IMODE(self.path.stat().st_mode)

    def test_preview_apply_verify_idempotence_and_byte_preservation(self):
        preview = secure_report(self.path)
        self.assertFalse(preview["changed"])
        self.assertFalse(preview["verified"])
        self.assertEqual(preview["before_mode"], "0664")
        self.assertEqual(preview["target_mode"], "0600")
        self.assertEqual(self.mode(), 0o664)
        self.assertEqual(preview["content_sha256"], sha256(report()).hexdigest())
        result = secure_report(self.path, approve=preview["approval_sha256"])
        self.assertTrue(result["verified"])
        self.assertTrue(result["changed"])
        self.assertEqual(result["after_mode"], "0600")
        self.assertEqual(self.mode(), 0o600)
        self.assertEqual(self.path.read_bytes(), report())
        current = secure_report(self.path)
        self.assertTrue(current["verified"])
        self.assertFalse(current["changed"])
        with patch("os.fchmod") as change:
            secure_report(self.path, approve=current["approval_sha256"])
            change.assert_not_called()

    def test_read_only_owner_never_gains_write(self):
        self.path.chmod(0o444)
        result = secure_report(self.path, approve=secure_report(self.path)["approval_sha256"])
        self.assertEqual(result["after_mode"], "0400")
        self.assertEqual(self.mode(), 0o400)

    def test_approval_exact_and_bound_to_raw_bytes_metadata_and_identity(self):
        for bad in ("", "0" * 64, True, 0):
            with self.assertRaises(ValueError):
                secure_report(self.path, approve=bad)

        def replace():
            alternate = self.root / "alternate"
            alternate.write_bytes(self.path.read_bytes())
            alternate.chmod(self.mode())
            alternate.replace(self.path)

        for change in (lambda: self.path.write_bytes(report() + b" "),
                       lambda: self.path.write_bytes(report("new")),
                       lambda: self.path.chmod(0o644), lambda: os.utime(self.path, (100, 100)),
                       replace):
            token = secure_report(self.path)["approval_sha256"]
            change()
            mode = self.mode()
            with self.assertRaisesRegex(ValueError, "Approval"):
                secure_report(self.path, approve=token)
            self.assertEqual(self.mode(), mode)

    def test_reject_symlink_in_any_component_and_hard_link(self):
        leaf = self.root / "leaf"
        leaf.symlink_to(self.path)
        parent = self.root / "parent"
        parent.symlink_to(self.root, target_is_directory=True)
        for path in (leaf, parent / self.path.name, self.root / ".." / self.root.name / self.path.name):
            with self.assertRaises((ValueError, OSError)):
                secure_report(path)
        os.link(self.path, self.root / "other-link")
        with self.assertRaises(ValueError):
            secure_report(self.path)
        self.assertEqual(self.mode(), 0o664)

    def test_reject_unsafe_file_types_owner_and_mode(self):
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for path in (self.root, fifo):
            with self.assertRaises(ValueError):
                secure_report(path)
        with patch("os.getuid", return_value=self.path.stat().st_uid + 1):
            with self.assertRaises(ValueError):
                secure_report(self.path)
        for mode in (0o700, 0o601, 0o1644, 0o4644, 0o2644, 0o066):
            self.path.chmod(mode)
            with self.assertRaises(ValueError):
                secure_report(self.path)

    def test_reject_unverified_or_ambiguous_documents(self):
        good = report()
        for bad in (b"", b"[]", b"\xff", good + good, good + b"!", report(schema="other"),
                    good.replace(b"caf", b"abc"), b'{"schema":"watch-dawg/defense-v1"}',
                    good.replace(b'"findings":', b'"findings": [], "findings":'),
                    good.replace(b'"summary":', b'"x":NaN,"summary":')):
            self.path.write_bytes(bad)
            with self.assertRaises(ValueError):
                secure_report(self.path)
        self.assertEqual(self.mode(), 0o664)

    def test_size_limit_before_read(self):
        with self.path.open("wb") as out:
            out.truncate(MAX_REPORT_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "64 MiB"):
            secure_report(self.path)

    def test_verify_actual_permissions(self):
        token = secure_report(self.path)["approval_sha256"]
        with patch("os.fchmod"), self.assertRaisesRegex(ValueError, "verify"):
            secure_report(self.path, approve=token)

    def test_replacement_after_open_never_changes_replacement(self):
        token = secure_report(self.path)["approval_sha256"]
        original_fchmod = os.fchmod

        def replace_before_change(fd, mode):
            self.path.rename(self.root / "old")
            self.path.write_bytes(report("replacement"))
            self.path.chmod(0o644)
            original_fchmod(fd, mode)

        with patch("os.fchmod", side_effect=replace_before_change):
            with self.assertRaises(ValueError):
                secure_report(self.path, approve=token)
        self.assertEqual(self.mode(), 0o644)
        self.assertEqual(self.path.read_bytes(), report("replacement"))


if __name__ == "__main__":
    unittest.main()
