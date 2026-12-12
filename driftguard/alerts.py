"""Deliver alerts: syslog, log file, webhook, external command."""

from __future__ import annotations

import json
import socket
import subprocess
import time
import urllib.request
from typing import Dict, List

from .config import Config


def build_payload(kind: str, summary: str, details: Dict) -> Dict:
    return {
        "tool": "driftguard",
        "host": socket.gethostname(),
        "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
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
