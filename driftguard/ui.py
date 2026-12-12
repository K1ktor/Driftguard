"""Console presentation: colors, symbols, readable values and layouts.

Only the terminal output lives here. Alerts (log, syslog, webhook) keep the
plain format from ``diff.format_text`` so they stay easy to grep and parse.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import time
from typing import Dict, Iterable, List, Optional, Tuple

from .diff import Report

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

CODES = {
    "bold": "1", "dim": "2", "italic": "3", "under": "4",
    "red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36",
    "white": "37", "gray": "90",
    "bred": "1;31", "bgreen": "1;32", "byellow": "1;33", "bcyan": "1;36", "bwhite": "1;37",
    "brand": "1;38;5;45",  # logo cyan (#00d7ff)
    "on_red": "1;97;41", "on_green": "1;30;42", "on_yellow": "1;30;43", "on_cyan": "1;30;46",
}

UNICODE_SYMBOLS = {
    "ok": "✔", "fail": "✖", "warn": "⚠", "info": "ℹ", "mod": "~", "add": "+", "rem": "−",
    "arrow": "→", "dot": "·", "logo": "◆", "bullet": "•", "mail": "✉", "ell": "…",
    "tl": "╭", "tr": "╮", "bl": "╰", "br": "╯", "h": "─", "v": "│",
}
ASCII_SYMBOLS = {
    "ok": "OK", "fail": "X", "warn": "!", "info": "i", "mod": "~", "add": "+", "rem": "-",
    "arrow": "->", "dot": "|", "logo": "*", "bullet": "*", "mail": ">", "ell": "...",
    "tl": "+", "tr": "+", "bl": "+", "br": "+", "h": "-", "v": "|",
}

FIELD_LABELS = {
    "sha256": "content", "size": "size", "mode": "permissions", "uid": "owner",
    "gid": "group", "mtime": "modified", "type": "type", "target": "link target", "inode": "inode",
    "attrs": "attributes", "acl": "ACL",
}

EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".sys", ".com", ".scr", ".cpl", ".msi", ".ps1", ".psm1",
                         ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk"}

_vt_enabled: Optional[bool] = None


def enable_windows_ansi() -> bool:
    """Turn on ANSI escape handling in the Windows console (Windows 10+).

    Windows Terminal already supports it; the classic console needs this flag.
    """
    global _vt_enabled
    if _vt_enabled is not None:
        return _vt_enabled
    _vt_enabled = False
    try:  # pragma: no cover - Windows only
        import ctypes
        kernel32 = ctypes.windll.kernel32
        ok = True
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                continue  # redirected, not a console
            ok &= bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
        _vt_enabled = ok
    except Exception:
        _vt_enabled = False
    return _vt_enabled


def visible_len(text: str) -> int:
    return len(_ANSI.sub("", text))


class Style:
    def __init__(self, color: bool, unicode: bool = True):
        self.color = color
        self.sym = UNICODE_SYMBOLS if unicode else ASCII_SYMBOLS

    def __call__(self, text: str, *styles: str) -> str:
        if not self.color or not styles:
            return text
        codes = ";".join(CODES[s] for s in styles)
        return f"\033[{codes}m{text}\033[0m"

    @classmethod
    def for_stream(cls, stream, mode: str = "auto") -> "Style":
        if mode == "always":
            color = True
        elif mode == "never" or os.environ.get("NO_COLOR"):
            color = False
        else:
            color = hasattr(stream, "isatty") and stream.isatty() and os.environ.get("TERM") != "dumb"
        if color and os.name == "nt" and not enable_windows_ansi():  # pragma: no cover
            color = mode == "always"
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        return cls(color, unicode=enc.startswith("utf"))


# --- readable values ------------------------------------------------------

def human_size(n: Optional[int]) -> str:
    if n is None:
        return "-"
    value = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{n} B"  # pragma: no cover


def human_mode(mode: Optional[str], kind: str = "file") -> str:
    """'0o4755' -> 'rwsr-xr-x' (no leading type letter)."""
    if mode is None:
        return "-"
    bits = int(mode, 8)
    type_bits = {"dir": stat.S_IFDIR, "symlink": stat.S_IFLNK}.get(kind, stat.S_IFREG)
    return stat.filemode(type_bits | bits)[1:]


def human_time(ts: Optional[int]) -> str:
    if ts is None:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def human_attrs(letters: Optional[str]) -> str:
    names = {"R": "read-only", "H": "hidden", "S": "system", "C": "compressed",
             "E": "encrypted", "O": "offline", "L": "reparse point"}
    if not letters:
        return "none"
    return f"{letters} ({', '.join(names.get(c, c) for c in letters)})"


def human_value(field: str, value, kind: str = "file", ell: str = "…") -> str:
    if value is None:
        return "(none)"
    if field in ("sha256", "acl"):
        return str(value)[:12] + ell
    if field == "attrs":
        return human_attrs(value)
    if field == "size":
        return human_size(value)
    if field == "mode":
        return f"{human_mode(value, kind)} ({str(value)[2:]})"
    if field == "mtime":
        return human_time(value)
    if field in ("uid", "gid"):
        return _name(field, value)
    return str(value)


def _name(field: str, ident: int) -> str:
    try:
        if field == "uid":
            import pwd
            return f"{pwd.getpwuid(ident).pw_name} ({ident})"
        import grp
        return f"{grp.getgrgid(ident).gr_name} ({ident})"
    except (KeyError, ImportError):
        return str(ident)


def human_duration(seconds: float) -> str:
    return f"{seconds * 1000:.0f} ms" if seconds < 1 else f"{seconds:.1f} s"


# --- risk hints -----------------------------------------------------------

def _mode(entry: Optional[Dict]) -> int:
    if not entry or not entry.get("mode"):
        return 0
    return int(entry["mode"], 8)


def risk_notes(old: Optional[Dict], new: Optional[Dict], path: str = "") -> List[str]:
    """Short warnings for changes that often mean a compromise."""
    notes = []
    before, after = _mode(old), _mode(new)
    gained = after & ~before
    if new and gained & stat.S_ISUID:
        notes.append("SUID bit set")
    if new and gained & stat.S_ISGID and new.get("type") != "dir":
        notes.append("SGID bit set")
    if new and gained & stat.S_IWOTH and new.get("type") != "symlink":
        notes.append("now world-writable")
    if old and new and (old.get("uid") != new.get("uid") or old.get("owner") != new.get("owner")):
        notes.append("owner changed")
    if old and new and old.get("acl") and new.get("acl") and old["acl"] != new["acl"]:
        notes.append("ACL changed")
    gained_attrs = set((new or {}).get("attrs") or "") - set((old or {}).get("attrs") or "")
    if old and "H" in gained_attrs:
        notes.append("now hidden")
    if old and new and old.get("type") == "file" and new.get("type") == "symlink":
        notes.append("file replaced by a symlink")
    if old is None and new and new.get("type") == "file" and (after & 0o111 or _windows_exe(new, path)):
        notes.append("new executable")
    return notes


def _windows_exe(entry: Dict, path: str) -> bool:
    """Windows has no exec bit: judge a new file by its extension."""
    return "mode" not in entry and os.path.splitext(path)[1].lower() in EXECUTABLE_EXTENSIONS


# --- layouts ----------------------------------------------------------------

def header(s: Style, command: str, details: Iterable[str] = ()) -> str:
    line = f"{s(s.sym['logo'], 'brand')} {s('Drift', 'bwhite')}{s('guard', 'brand')} {s(command, 'bold')}"
    parts = [p for p in details if p]
    if parts:
        line += "  " + s(f" {s.sym['dot']} ".join(parts), "gray")
    return line


def box(s: Style, title: str, rows: List[str], color: str = "gray") -> str:
    width = max([visible_len(r) for r in rows] + [visible_len(title) + 2]) + 2
    top = s(s.sym["tl"] + s.sym["h"], color) + " " + s(title, "bold") + " " + \
        s(s.sym["h"] * (width - visible_len(title) - 3) + s.sym["tr"], color)
    out = [top]
    for r in rows:
        pad = width - visible_len(r) - 1
        out.append(f"{s(s.sym['v'], color)} {r}{' ' * pad}{s(s.sym['v'], color)}")
    out.append(s(s.sym["bl"] + s.sym["h"] * width + s.sym["br"], color))
    return "\n".join(out)


def badge(s: Style, text: str, color: str) -> str:
    return s(f" {text} ", f"on_{color}") if s.color else f"[{text}]"


def _entry_summary(s: Style, e: Dict) -> str:
    kind = e.get("type", "?")
    parts = [kind]
    if kind == "file":
        parts.append(human_size(e.get("size")))
    if kind == "symlink":
        parts.append(f"{s.sym['arrow']} {e.get('target')}")
    if e.get("mode") and kind != "symlink":
        parts.append(human_mode(e["mode"], kind))
    if e.get("attrs"):
        parts.append(f"attributes {e['attrs']}")
    return s(f"({', '.join(parts)})", "gray")


def render_report(s: Style, report: Report, old: Dict[str, Dict], new: Dict[str, Dict],
                  accept: bool = False) -> Tuple[str, int]:
    """The list of changes plus a summary box. Returns (text, risky count)."""
    lines: List[str] = []
    risky = 0
    label_w = max(len(v) for v in FIELD_LABELS.values())

    def risk_line(notes):
        return "   " + s(f"{s.sym['warn']} " + ", ".join(notes), "byellow")

    for c in report.modified:
        notes = risk_notes(old.get(c.path), new.get(c.path), c.path)
        risky += bool(notes)
        lines.append(f"  {s(s.sym['mod'], 'byellow')} {s('MODIFIED', 'yellow')}  {s(c.path, 'bold')}"
                     + (risk_line(notes) if notes else ""))
        kind_old = (old.get(c.path) or {}).get("type", "file")
        kind_new = (new.get(c.path) or {}).get("type", "file")
        for f, (o, n) in c.fields.items():
            label = FIELD_LABELS.get(f, f).ljust(label_w)
            lines.append(f"      {s(label, 'gray')}  {s(human_value(f, o, kind_old, s.sym['ell']), 'red')}"
                         f" {s(s.sym['arrow'], 'gray')} {s(human_value(f, n, kind_new, s.sym['ell']), 'green')}")
    for p in report.added:
        notes = risk_notes(None, new.get(p), p)
        risky += bool(notes)
        lines.append(f"  {s(s.sym['add'], 'bcyan')} {s('ADDED   ', 'cyan')}  {s(p, 'bold')} "
                     f"{_entry_summary(s, new.get(p, {}))}" + (risk_line(notes) if notes else ""))
    for p in report.removed:
        lines.append(f"  {s(s.sym['rem'], 'bred')} {s('REMOVED ', 'red')}  {s(p, 'bold')} "
                     f"{_entry_summary(s, old.get(p, {}))}")

    rows = [
        f"{s(s.sym['mod'], 'byellow')} modified   {s(str(len(report.modified)).rjust(4), 'bold')}",
        f"{s(s.sym['add'], 'bcyan')} added      {s(str(len(report.added)).rjust(4), 'bold')}",
        f"{s(s.sym['rem'], 'bred')} removed    {s(str(len(report.removed)).rjust(4), 'bold')}",
    ]
    if risky:
        rows.append(f"{s(s.sym['warn'], 'byellow')} {s('suspicious', 'yellow')} {s(str(risky).rjust(4), 'byellow')}")
    title = "To accept" if accept else "Summary"
    return "\n".join(lines) + "\n\n" + box(s, title, rows), risky


def status_line(s: Style, ok: bool, text: str, color: Optional[str] = None) -> str:
    color = color or ("bgreen" if ok else "bred")
    return f"{s(s.sym['ok'] if ok else s.sym['fail'], color)} {s(text, color)}"


def warn(s: Style, text: str, hint: str = "") -> str:
    line = f"{s(s.sym['warn'], 'byellow')} {s(text, 'yellow')}"
    if hint:
        line += "\n  " + s(hint, "gray")
    return line


def error(s: Style, text: str, hint: str = "") -> str:
    line = f"{s(s.sym['fail'], 'bred')} {s('error:', 'bred')} {text}"
    if hint:
        line += "\n  " + s(hint, "gray")
    return line


def tamper_banner(s: Style, message: str) -> str:
    rows = [
        s("The baseline database cannot be trusted.", "bold"),
        message,
        "",
        s("Someone may have edited it to hide changes. Restore the baseline", "gray"),
        s("and key from a trusted copy before running 'driftguard update'.", "gray"),
    ]
    return badge(s, "TAMPER ALERT", "red") + "\n" + box(s, "Baseline integrity", rows, "red")


class Progress:
    """A one-line spinner on stderr while scanning (only on a terminal)."""

    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, s: Style, label: str, stream=None, enabled: Optional[bool] = None):
        self.s, self.label = s, label
        self.stream = stream or sys.stderr
        self.enabled = (hasattr(self.stream, "isatty") and self.stream.isatty()) if enabled is None else enabled
        self.frames = self.FRAMES if s.sym is UNICODE_SYMBOLS else "|/-\\"
        self.count, self.start, self._last = 0, time.monotonic(), 0.0

    def __call__(self, path: str) -> None:
        self.count += 1
        if not self.enabled:
            return
        now = time.monotonic()
        if now - self._last < 0.08:
            return
        self._last = now
        frame = self.frames[int(now * 12) % len(self.frames)]
        short = path if len(path) < 50 else self.s.sym["ell"] + path[-49:]
        self.stream.write(f"\r\033[K{self.s(frame, 'cyan')} {self.label} "
                          f"{self.s(str(self.count), 'bold')} {self.s(short, 'gray')}")
        self.stream.flush()

    def done(self) -> float:
        if self.enabled:
            self.stream.write("\r\033[K")
            self.stream.flush()
        return time.monotonic() - self.start
