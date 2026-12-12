"""Walk the filesystem and record the state of every file."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
from typing import Callable, Dict, Iterable, List

CHUNK = 1024 * 1024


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
    """A pattern matches the full path, a parent directory, or the base name."""
    name = os.path.basename(path)
    for pat in patterns:
        if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(name, pat):
            return True
        if not any(c in pat for c in "*?[") and path.startswith(pat.rstrip("/") + "/"):
            return True
    return False


def _kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


def describe(path: str) -> Dict:
    """Return the recorded attributes of one path (never follows symlinks)."""
    st = os.lstat(path)
    kind = _kind(st.st_mode)
    entry = {
        "type": kind,
        "size": st.st_size,
        "mode": oct(stat.S_IMODE(st.st_mode)),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mtime": int(st.st_mtime),
        "inode": st.st_ino,
    }
    if kind == "file":
        try:
            entry["sha256"] = sha256_file(path)
        except OSError as exc:
            entry["error"] = f"{type(exc).__name__}: {exc.strerror or exc}"
    elif kind == "symlink":
        entry["target"] = os.readlink(path)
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
