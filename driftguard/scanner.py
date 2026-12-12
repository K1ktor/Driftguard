"""Walk the filesystem and record the state of every file."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
from typing import Callable, Dict, Iterable, List

CHUNK = 1024 * 1024
WINDOWS = os.name == "nt"

if WINDOWS:  # pragma: no cover - exercised by the Windows CI job
    from . import winsec


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def is_excluded(path: str, patterns: Iterable[str]) -> bool:
    """A pattern matches the full path, a parent directory, or the base name.

    On Windows the match ignores case and accepts / or \\ as separator.
    """
    path_n = os.path.normcase(path)
    name = os.path.basename(path_n)
    for pat in patterns:
        pat_n = os.path.normcase(pat)
        if fnmatch.fnmatch(path_n, pat_n) or fnmatch.fnmatch(name, pat_n):
            return True
        if not any(c in pat for c in "*?["):
            prefix = pat_n.rstrip("/\\") + os.sep
            if path_n.startswith(prefix):
                return True
    return False


def _kind(st) -> str:
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        return "symlink"
    if WINDOWS and getattr(st, "st_reparse_tag", 0) == 0xA0000003:
        return "symlink"  # directory junction: record its target, never descend
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    return "other"


def _error(exc: OSError) -> str:
    return f"{type(exc).__name__}: {exc.strerror or exc}"


def describe(path: str) -> Dict:
    """Return the recorded attributes of one path (never follows symlinks)."""
    st = os.lstat(path)
    kind = _kind(st)
    entry = {"type": kind, "size": st.st_size}
    if WINDOWS:  # pragma: no cover - exercised by the Windows CI job
        # POSIX mode/uid/gid mean nothing here: record attributes, owner and ACL.
        entry["attrs"] = winsec.attr_string(getattr(st, "st_file_attributes", 0))
        if kind != "symlink":
            try:
                entry["owner"], entry["acl"] = winsec.security(path)
            except OSError as exc:
                entry["error"] = _error(exc)
    else:
        entry.update(mode=oct(stat.S_IMODE(st.st_mode)), uid=st.st_uid, gid=st.st_gid)
    entry["mtime"] = int(st.st_mtime)
    entry["inode"] = st.st_ino

    if kind == "file":
        try:
            entry["sha256"] = sha256_file(path)
        except OSError as exc:
            entry["error"] = _error(exc)
    elif kind == "symlink":
        try:
            entry["target"] = os.readlink(path)
        except OSError as exc:  # e.g. a reparse point Python cannot read
            entry["target"] = None
            entry["error"] = _error(exc)
    if kind == "dir":
        # Directory size and mtime change whenever an entry is added or
        # removed; those changes are reported as added/removed files instead.
        entry.pop("size")
        entry.pop("mtime")
    return entry


def scan(include: List[str], exclude: List[str], one_file_system: bool = True,
         errors: List[str] | None = None,
         progress: Callable[[str], None] | None = None) -> Dict[str, Dict]:
    """Scan every path in ``include`` and return {path: attributes}.

    ``progress`` is called with each path recorded (for a progress display).
    """
    result: Dict[str, Dict] = {}
    errors = errors if errors is not None else []

    for root in include:
        root = os.path.abspath(root)
        if is_excluded(root, exclude):
            continue
        try:
            root_dev = os.lstat(root).st_dev
        except FileNotFoundError:
            errors.append(f"{root}: does not exist, skipped")
            continue
        except OSError as exc:
            errors.append(f"{root}: {exc}")
            continue

        stack = [root]
        while stack:
            path = stack.pop()
            if path in result:
                continue
            try:
                entry = describe(path)
            except OSError as exc:
                errors.append(f"{path}: {exc}")
                continue
            result[path] = entry
            if progress:
                progress(path)
            if "error" in entry:
                errors.append(f"{path}: {entry['error']}")

            if entry["type"] != "dir":
                continue
            if one_file_system and os.lstat(path).st_dev != root_dev:
                continue
            try:
                names = os.listdir(path)
            except OSError as exc:
                errors.append(f"{path}: {exc}")
                continue
            for name in sorted(names, reverse=True):
                child = os.path.join(path, name)
                if not is_excluded(child, exclude):
                    stack.append(child)
    return result
