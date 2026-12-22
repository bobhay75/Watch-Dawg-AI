"""Tighten one explicitly selected, owned Watch-Dawg report on POSIX.

A dry run returns a snapshot token. Applying the same token is conditional on
the file still matching the snapshot. The token is not a secret or a signature.
This only removes group/other mode permissions. It cannot revoke existing open
handles. The lock is advisory, so use a trusted local directory without other
writers. Rechecks detect concurrent changes but do not provide a transaction.
"""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
import stat

MAX_REPORT_BYTES = 64 * 1024 * 1024
SCHEMA = "watch-dawg/defense-v1"


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key in report")
        result[key] = value
    return result


def _validate(data):
    try:
        report = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(report, dict) or report.get("schema") != SCHEMA:
            raise ValueError("Expected a Watch-Dawg defense report")
        receipt = report.pop("receipt_sha256", None)
        if not isinstance(receipt, str) or receipt != sha256(_canonical(report)).hexdigest():
            raise ValueError("Report receipt does not match")
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Expected a single valid UTF-8 JSON report") from exc
    return receipt


def _metadata(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Expected a regular, single-link file")
    if info.st_uid != os.getuid() or info.st_uid != os.geteuid():
        raise ValueError("Report must be owned by the current user")
    mode = stat.S_IMODE(info.st_mode)
    if mode & ~0o666 or not mode & stat.S_IRUSR:
        raise ValueError("Report must be owner-readable with no executable or special bits")
    if not 0 < info.st_size <= MAX_REPORT_BYTES:
        raise ValueError("Report is empty or exceeds 64 MiB")
    # Exclude access time because reading the file can update it.
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns, mode)


@contextmanager
def _open_report(path):
    """Open every component relative to a pinned directory, never via a symlink."""
    nofollow = os.O_NOFOLLOW | os.O_NONBLOCK
    dir_flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | nofollow
    parent = os.open("/" if path.startswith("/") else ".", dir_flags)
    try:
        parts = [p for p in path.split("/") if p and p != "."]
        for name in parts[:-1]:
            subdir = os.open(name, dir_flags, dir_fd=parent)
            os.close(parent)
            parent = subdir
        name = parts[-1]
        expected = _metadata(os.stat(name, dir_fd=parent, follow_symlinks=False))
        fd = os.open(name, os.O_RDONLY | nofollow | getattr(os, "O_NOCTTY", 0),
                     dir_fd=parent)
        try:
            if _metadata(os.fstat(fd)) != expected:
                raise ValueError("Report changed while opening")
            yield fd
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _read(fd, info):
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(fd, "rb", closefd=False) as stream:
        data = stream.read(info.st_size + 1)
    if len(data) != info.st_size or _metadata(os.fstat(fd)) != _metadata(info):
        raise ValueError("Report changed while reading")
    return data


def _recheck(path, fd, info):
    with _open_report(path) as check:
        snapshot = _metadata(info)
        if _metadata(os.fstat(check)) != snapshot or _metadata(os.fstat(fd)) != snapshot:
            raise ValueError("Report path or contents changed")


def secure_report(path, *, approve=None):
    """Preview with no approval, or apply an exact prior approval_sha256.

    before_mode and after_mode reflect observed permissions. target_mode is
    the proposed owner-only mode. Reject unsafe input or stale approvals.
    """
    if os.name != "posix" or not all(hasattr(os, name) for name in
                                     ("O_NOFOLLOW", "O_DIRECTORY", "fchmod")):
        raise ValueError("POSIX descriptor-based file access required")
    import fcntl

    path = os.fsdecode(path)
    if (not path or "\x00" in path or path.startswith("//") or
            path.split("/")[-1] in ("", ".") or ".." in path.split("/")):
        raise ValueError("Select one report file without parent traversal")
    with _open_report(path) as fd:
        lock = fcntl.LOCK_SH if approve is None else fcntl.LOCK_EX
        fcntl.flock(fd, lock | fcntl.LOCK_NB)
        info = os.fstat(fd)
        snapshot = _metadata(info)
        data = _read(fd, info)
        receipt = _validate(data)
        digest = sha256(data).hexdigest()
        del data
        before = stat.S_IMODE(info.st_mode)
        target = before & 0o600
        token = sha256(_canonical(["owner_only_v1", os.fsencode(os.path.abspath(path)).hex(),
                                   snapshot, digest, target])).hexdigest()
        if approve is not None and (type(approve) is not str or approve != token):
            raise ValueError("Approval does not match this report snapshot")
        _recheck(path, fd, info)
        after = before
        if approve is not None and before != target:
            os.fchmod(fd, target)
            current = os.fstat(fd)
            after = stat.S_IMODE(current.st_mode)
            # ctime changes on fchmod, but identity, size, mtime and bytes must not.
            if (after != target or _metadata(current)[:6] != snapshot[:6] or
                    sha256(_read(fd, current)).hexdigest() != digest):
                raise ValueError("Could not verify report after permission change")
            _recheck(path, fd, current)
        return {"approval_sha256": token, "content_sha256": digest,
                "receipt_sha256": receipt, "before_mode": f"{before:04o}",
                "target_mode": f"{target:04o}", "after_mode": f"{after:04o}",
                "changed": before != after, "verified": after == target}
