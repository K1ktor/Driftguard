"""Deliver alerts: syslog, log file, webhook, external command."""

from __future__ import annotations

import json
import socket
import subprocess
import urllib.request
from typing import Dict, List

from .config import Config
from .store import now_iso

EVENT_SOURCE = "Driftguard"
EVENT_ID_CHANGES = 100
EVENT_ID_TAMPER = 101
EVENTLOG_MAX = 30000  # eventcreate's description limit is 32 KB


def build_payload(kind: str, summary: str, details: Dict) -> Dict:
    return {
        "tool": "driftguard",
        "host": socket.gethostname(),
        "time": now_iso(),
        "kind": kind,  # "changes" or "tamper"
        "summary": summary,
        "details": details,
    }


def send(cfg: Config, payload: Dict, text: str) -> List[str]:
    """Send the alert on every configured channel. Returns delivery errors."""
    errors: List[str] = []

    if cfg.syslog:
        try:
            import syslog

            syslog.openlog("driftguard", syslog.LOG_PID, syslog.LOG_AUTH)
            for line in text.splitlines():
                syslog.syslog(syslog.LOG_ALERT, line)
            syslog.closelog()
        except Exception as exc:  # pragma: no cover - platform dependent
            errors.append(f"syslog: {exc}")

    if cfg.eventlog:
        try:
            write_eventlog(payload, text)
        except Exception as exc:
            errors.append(f"eventlog: {exc}")

    if cfg.log_file:
        try:
            with open(cfg.log_file, "a", encoding="utf-8") as fh:
                fh.write(f"--- {payload['time']} {payload['host']}\n{text}\n")
        except OSError as exc:
            errors.append(f"log_file: {exc}")

    if cfg.webhook:
        try:
            body = json.dumps({"text": f"[{payload['host']}] {text}", **payload}).encode("utf-8")
            req = urllib.request.Request(
                cfg.webhook, data=body, headers={"Content-Type": "application/json"}, method="POST"
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                resp.read()
        except Exception as exc:
            errors.append(f"webhook: {exc}")

    if cfg.command:
        try:
            subprocess.run(
                cfg.command, shell=True, input=json.dumps(payload).encode("utf-8"),
                timeout=60, check=True,
            )
        except Exception as exc:
            errors.append(f"command: {exc}")

    return errors


def write_eventlog(payload: Dict, text: str) -> None:
    """Write to the Windows Application log with the built-in eventcreate tool.

    Event IDs: 100 = files changed (Warning), 101 = baseline tampered (Error).
    Needs administrator rights the first time, to register the source.
    """
    tamper = payload.get("kind") == "tamper"
    if len(text) > EVENTLOG_MAX:
        text = text[:EVENTLOG_MAX] + "\n... (truncated, see the log file or run driftguard check)"
    subprocess.run(
        ["eventcreate", "/L", "APPLICATION", "/SO", EVENT_SOURCE,
         "/T", "ERROR" if tamper else "WARNING",
         "/ID", str(EVENT_ID_TAMPER if tamper else EVENT_ID_CHANGES), "/D", text],
        capture_output=True, timeout=30, check=True,
    )
