"""Configuration loading (INI format, standard library only)."""

from __future__ import annotations

import configparser
import os
from dataclasses import dataclass, field
from typing import List, Optional

DEFAULT_CONFIG_PATH = "/etc/driftguard/driftguard.conf"

DEFAULT_INCLUDE = ["/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib/systemd", "/boot"]
DEFAULT_EXCLUDE = [
    "/etc/mtab",
    "/etc/adjtime",
    "/etc/ld.so.cache",
    "*.swp",
    "*~",
]

# Attributes that can be compared between baseline and current state.
ALL_FIELDS = ["type", "sha256", "size", "mode", "uid", "gid", "mtime", "inode", "target"]


@dataclass
class Config:
    include: List[str] = field(default_factory=lambda: list(DEFAULT_INCLUDE))
    exclude: List[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE))
    database: str = "/var/lib/driftguard/baseline.json"
    key_file: Optional[str] = "/etc/driftguard/key"
    ignore_fields: List[str] = field(default_factory=lambda: ["inode"])
    one_file_system: bool = True
    # alerts
    syslog: bool = False
    log_file: Optional[str] = None
    webhook: Optional[str] = None
    command: Optional[str] = None

    @property
    def compare_fields(self) -> List[str]:
        return [f for f in ALL_FIELDS if f not in self.ignore_fields]


def _list(value: str) -> List[str]:
    """Split a value on newlines and commas, dropping blanks."""
    items = []
    for line in value.replace(",", "\n").splitlines():
        line = line.strip()
        if line:
            items.append(line)
    return items


def _opt(value: str) -> Optional[str]:
    value = value.strip()
    return value or None


def load_config(path: Optional[str]) -> Config:
    """Load a config file. With no path, use the default file if it exists."""
    cfg = Config()
    if path is None:
        if not os.path.exists(DEFAULT_CONFIG_PATH):
            return cfg
        path = DEFAULT_CONFIG_PATH
    if not os.path.exists(path):
        raise FileNotFoundError(f"config file not found: {path}")

    parser = configparser.ConfigParser(interpolation=None)
    parser.read(path, encoding="utf-8")

    if parser.has_section("paths"):
        s = parser["paths"]
        if "include" in s:
            cfg.include = _list(s["include"])
        if "exclude" in s:
            cfg.exclude = _list(s["exclude"])

    if parser.has_section("database"):
        s = parser["database"]
        cfg.database = s.get("path", cfg.database).strip()
        if "key_file" in s:
            cfg.key_file = _opt(s["key_file"])

    if parser.has_section("options"):
        s = parser["options"]
        if "ignore_fields" in s:
            cfg.ignore_fields = _list(s["ignore_fields"])
            unknown = set(cfg.ignore_fields) - set(ALL_FIELDS)
            if unknown:
                raise ValueError(f"unknown ignore_fields: {', '.join(sorted(unknown))}")
        cfg.one_file_system = s.getboolean("one_file_system", cfg.one_file_system)

    if parser.has_section("alerts"):
        s = parser["alerts"]
        cfg.syslog = s.getboolean("syslog", cfg.syslog)
        cfg.log_file = _opt(s.get("log_file", ""))
        cfg.webhook = _opt(s.get("webhook", ""))
        cfg.command = _opt(s.get("command", ""))

    return cfg
