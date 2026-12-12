"""Save and load the baseline database, signed with HMAC-SHA256.

The signature means someone who changes a monitored file cannot quietly
rewrite the baseline to hide it, unless they also have the key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
import tempfile
import time
from typing import Dict, Optional, Tuple

FORMAT_VERSION = 1


class BaselineError(Exception):
    """The baseline is missing, unreadable or fails its signature check."""

    def __init__(self, message: str, tamper: bool = False):
        super().__init__(message)
        self.tamper = tamper


def _canonical(doc: Dict) -> bytes:
    body = {k: v for k, v in doc.items() if k != "hmac"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def read_key(key_file: Optional[str]) -> Optional[bytes]:
    if not key_file or not os.path.exists(key_file):
        return None
    with open(key_file, "rb") as fh:
        key = fh.read().strip()
    if not key:
        raise BaselineError(f"key file is empty: {key_file}")
    return key


def generate_key(key_file: str, force: bool = False) -> None:
    if os.path.exists(key_file) and not force:
        raise FileExistsError(f"key file already exists: {key_file} (use --force)")
    os.makedirs(os.path.dirname(os.path.abspath(key_file)), exist_ok=True)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(secrets.token_hex(32) + "\n")
    os.chmod(key_file, 0o600)


def save(path: str, entries: Dict[str, Dict], include, key: Optional[bytes]) -> None:
    doc = {
        "format": FORMAT_VERSION,
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "host": socket.gethostname(),
        "include": list(include),
        "entries": entries,
    }
    if key:
        doc["hmac"] = hmac.new(key, _canonical(doc), hashlib.sha256).hexdigest()

    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".baseline-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load(path: str, key: Optional[bytes]) -> Tuple[Dict, bool]:
    """Return (document, signed). Raises BaselineError on a bad signature."""
    if not os.path.exists(path):
        raise BaselineError(f"no baseline at {path}: run 'driftguard init' first")
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc

    if doc.get("format") != FORMAT_VERSION or "entries" not in doc:
        raise BaselineError(f"unsupported baseline format in {path}")

    signature = doc.get("hmac")
    if key:
        if not signature:
            raise BaselineError("baseline is NOT signed but a key is configured: possible tampering", tamper=True)
        expected = hmac.new(key, _canonical(doc), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise BaselineError("baseline signature is INVALID: the database was modified or the key changed", tamper=True)
        return doc, True
    if signature:
        raise BaselineError("baseline is signed but the key file is missing: cannot verify, possible tampering", tamper=True)
    return doc, False
