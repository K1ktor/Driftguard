"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from typing import Dict, List, Optional

from . import __version__, alerts, store, ui
from .config import DEFAULT_CONFIG_PATH, Config, load_config
from .diff import compare, format_text
from .scanner import scan

EXIT_OK = 0
EXIT_CHANGES = 1
EXIT_ERROR = 2
EXIT_TAMPER = 3


class Console:
    """Styled printing to stdout (results) and stderr (warnings, errors)."""

    def __init__(self, color_mode: str = "auto", json_mode: bool = False):
        self.out = ui.Style.for_stream(sys.stdout, color_mode)
        self.err = ui.Style.for_stream(sys.stderr, color_mode)
        self.json_mode = json_mode

    def print(self, text: str = "") -> None:
        if not self.json_mode:
            print(text)

    def warn(self, text: str, hint: str = "") -> None:
        print(ui.warn(self.err, text, hint), file=sys.stderr)

    def error(self, text: str, hint: str = "") -> None:
        print(ui.error(self.err, text, hint), file=sys.stderr)


def _config(args) -> Config:
    cfg = load_config(args.config)
    if args.path:
        cfg.include = args.path
    if args.exclude:
        cfg.exclude = cfg.exclude + args.exclude
    if args.db:
        cfg.database = args.db
    if args.key is not None:
        cfg.key_file = args.key or None
    return cfg


def _scan(cfg: Config, con: Console, quiet: bool):
    errors: List[str] = []
    progress = ui.Progress(con.err, "Scanning", enabled=False if con.json_mode else None)
    entries = scan(cfg.include, cfg.exclude, cfg.one_file_system, errors, progress=progress)
    elapsed = progress.done()
    s = con.out
    con.print(f"{s(s.sym['ok'], 'bgreen')} Scanned {s(str(len(entries)), 'bold')} entries "
              f"in {ui.human_duration(elapsed)} {s('(' + ', '.join(cfg.include) + ')', 'gray')}")
    if errors and not quiet:
        con.warn(f"{len(errors)} path(s) could not be read fully:")
        for e in errors[:10]:
            print("    " + con.err(e, "gray"), file=sys.stderr)
        if len(errors) > 10:
            print("    " + con.err(f"... and {len(errors) - 10} more", "gray"), file=sys.stderr)
    return entries


def _warn_unsigned(con: Console, key) -> None:
    if key is None:
        con.warn("Baseline is not signed: someone could edit it unnoticed.",
                 "Protect it with: driftguard genkey && driftguard init --force")


def _type_counts(entries: Dict[str, Dict]) -> str:
    c = Counter(e.get("type", "?") for e in entries.values())
    names = {"file": "files", "dir": "directories", "symlink": "symlinks", "other": "other"}
    return ", ".join(f"{c[k]} {v}" for k, v in names.items() if c.get(k))


def _channels(cfg: Config) -> List[str]:
    out = []
    if cfg.syslog:
        out.append("syslog")
    if cfg.eventlog:
        out.append("Windows Event Log")
    if cfg.log_file:
        out.append(f"log file {cfg.log_file}")
    if cfg.webhook:
        out.append("webhook")
    if cfg.command:
        out.append("command")
    return out


def _send_alert(cfg: Config, con: Console, payload: Dict, text: str) -> None:
    channels = _channels(cfg)
    s = con.out
    if not channels:
        con.print(s(f"{s.sym['info']} No alert channels configured (see [alerts] in the config).", "gray"))
        return
    errors = alerts.send(cfg, payload, text)
    for e in errors:
        con.warn(f"Alert delivery failed: {e}")
    if len(errors) < len(channels):
        con.print(f"{s(s.sym['mail'], 'bcyan')} Alert sent via {s(', '.join(channels), 'bold')}")


def _baseline_details(doc: Dict, signed: bool, s: ui.Style) -> List[str]:
    created = (doc.get("created") or "?").replace("T", " ")[:16]
    sig = s(f"{s.sym['ok']} signed", "green") if signed else s("unsigned", "yellow")
    return [f"host {doc.get('host', '?')}", f"baseline {created}", sig]


# --- commands ---------------------------------------------------------------

def cmd_genkey(cfg: Config, args, con: Console) -> int:
    if not cfg.key_file:
        con.error("no key file configured", "Use --key PATH or set key_file in [database].")
        return EXIT_ERROR
    try:
        store.generate_key(cfg.key_file, force=args.force)
    except FileExistsError:
        con.error(f"a key already exists at {cfg.key_file}",
                  "Use --force to replace it (then run 'driftguard init --force').")
        return EXIT_ERROR
    s = con.out
    con.print(ui.header(s, "genkey"))
    who = "Administrators and SYSTEM only" if os.name == "nt" else "mode 600"
    con.print(ui.status_line(s, True, f"Key written to {cfg.key_file} ({who})"))
    con.print(s("  Keep a copy off this machine: whoever has the key can re-sign the baseline.", "gray"))
    return EXIT_OK


def cmd_init(cfg: Config, args, con: Console) -> int:
    if os.path.exists(cfg.database) and not args.force:
        con.error(f"a baseline already exists at {cfg.database}",
                  "Use 'driftguard update' to accept changes, or 'init --force' to start over.")
        return EXIT_ERROR
    s = con.out
    key = store.read_key(cfg.key_file)
    con.print(ui.header(s, "init", [f"database {cfg.database}"]))
    _warn_unsigned(con, key)
    entries = _scan(cfg, con, args.quiet)
    store.save(cfg.database, entries, cfg.include, key)
    con.print()
    con.print(ui.status_line(s, True, f"Baseline created: {len(entries)} entries"))
    con.print(s(f"  {_type_counts(entries)}", "gray"))
    signed = f"signed with {cfg.key_file}" if key else "not signed"
    con.print(s(f"  {signed} {s.sym['dot']} saved to {cfg.database}", "gray"))
    con.print()
    con.print(f"  Next: run {s('driftguard check', 'bcyan')} to compare against it.")
    return EXIT_OK


def _load_or_report(cfg: Config, con: Console, args, alert: bool):
    """Load the baseline. On failure report it and return (None, exit code)."""
    key = store.read_key(cfg.key_file)
    as_json = getattr(args, "json", False)
    try:
        doc, signed = store.load(cfg.database, key)
        return (doc, signed, key), None
    except store.BaselineError as exc:
        if as_json:
            print(json.dumps({"status": "tamper" if exc.tamper else "error", "error": str(exc)}))
        if exc.tamper:
            if not as_json:
                print(ui.tamper_banner(con.err, str(exc)), file=sys.stderr)
            if alert:
                msg = f"ALERT: {exc}"
                errors = alerts.send(cfg, alerts.build_payload("tamper", msg, {"error": str(exc)}), msg)
                for e in errors:
                    con.warn(f"Alert delivery failed: {e}")
            return None, EXIT_TAMPER
        if not as_json:
            missing = "driftguard init" in str(exc)
            con.error(str(exc).split(": run")[0], "Create one with: driftguard init" if missing else "")
        return None, EXIT_ERROR


def cmd_check(cfg: Config, args, con: Console) -> int:
    loaded, code = _load_or_report(cfg, con, args, alert=not args.no_alert)
    if loaded is None:
        return code
    doc, signed, key = loaded
    s = con.out

    con.print(ui.header(s, "check", _baseline_details(doc, signed, s)))
    if key is None and not args.quiet:
        _warn_unsigned(con, key)
    current = _scan(cfg, con, args.quiet)
    report = compare(doc["entries"], current, cfg.compare_fields)

    if args.json:
        print(json.dumps({"status": "clean" if report.clean else "changes",
                          "baseline_created": doc.get("created"), **report.to_dict()}, indent=2))
    elif report.clean:
        con.print(ui.status_line(s, True, "All good: no changes since the baseline."))
    else:
        con.print()
        con.print(f"{ui.badge(s, 'ALERT', 'red')} {s(f'{report.total} change(s) since the baseline', 'bred')}")
        con.print()
        body, _ = ui.render_report(s, report, doc["entries"], current)
        con.print(body)

    if not report.clean and not args.no_alert:
        text = format_text(report)  # plain text for alerts
        _send_alert(cfg, con, alerts.build_payload("changes", text.splitlines()[0], report.to_dict()), text)

    if args.update and not report.clean:
        store.save(cfg.database, current, cfg.include, key)
        con.print(ui.status_line(s, True, f"Baseline updated: {len(current)} entries."))
    elif not report.clean:
        con.print(s("  Expected changes (e.g. after an upgrade)? Accept them with: driftguard update", "gray"))

    return EXIT_OK if report.clean else EXIT_CHANGES


def cmd_update(cfg: Config, args, con: Console) -> int:
    s = con.out
    key = store.read_key(cfg.key_file)
    old: Dict[str, Dict] = {}
    try:
        old = store.load(cfg.database, key)[0]["entries"]
    except store.BaselineError as exc:
        if not args.force:
            con.error(str(exc), "Use --force to rebuild the baseline anyway.")
            return EXIT_ERROR
        con.warn(f"Rebuilding despite: {exc}")
    con.print(ui.header(s, "update", [f"database {cfg.database}"]))
    _warn_unsigned(con, key)
    current = _scan(cfg, con, args.quiet)
    report = compare(old, current, cfg.compare_fields)

    if report.clean:
        con.print(ui.status_line(s, True, "Nothing to accept: files match the baseline."))
        return EXIT_OK

    con.print()
    con.print(f"{ui.badge(s, 'REVIEW', 'yellow')} {s(f'Accepting: {report.total} change(s)', 'byellow')}")
    con.print()
    body, risky = ui.render_report(s, report, old, current, accept=True)
    con.print(body)
    if risky:
        con.print(ui.warn(s, f"{risky} change(s) look suspicious. Make sure they are yours."))

    if not args.yes:
        prompt = f"{s('?', 'bcyan')} {s('Accept these changes into the baseline?', 'bold')} {s('[y/N]', 'gray')} "
        answer = input(prompt).strip().lower()
        if answer not in ("y", "yes", "t", "tak"):
            con.print(ui.status_line(s, False, "Aborted, baseline unchanged.", "byellow"))
            return EXIT_ERROR
    store.save(cfg.database, current, cfg.include, key)
    con.print(ui.status_line(s, True, f"Baseline updated: {len(current)} entries"))
    return EXIT_OK


def cmd_status(cfg: Config, args, con: Console) -> int:
    s = con.out
    con.print(ui.header(s, "status"))
    key = store.read_key(cfg.key_file)
    config_file = args.config or (DEFAULT_CONFIG_PATH if os.path.exists(DEFAULT_CONFIG_PATH) else None)

    def row(label, value):
        return f"{s(label.ljust(10), 'gray')} {value}"

    def list_rows(label, items, width=76):
        """One row per line, wrapping long lists so the box stays readable."""
        lines, cur = [], ""
        for item in items:
            piece = item if not cur else f"{cur}, {item}"
            if cur and len(piece) > width:
                lines.append(cur + ",")
                cur = item
            else:
                cur = piece
        lines.append(cur or "-")
        return [row(label if i == 0 else "", text) for i, text in enumerate(lines)]

    rows = [
        row("config", config_file or s("(built-in defaults)", "gray")),
        *list_rows("watching", cfg.include),
        *list_rows("excluding", cfg.exclude),
        row("ignoring", ", ".join(cfg.ignore_fields) or "-"),
        row("key", s(f"{s.sym['ok']} {cfg.key_file}", "green") if key
            else s(f"{s.sym['warn']} none, baseline not signed", "yellow")),
        row("alerts", ", ".join(_channels(cfg)) or s("none configured", "yellow")),
    ]
    con.print(ui.box(s, "Configuration", rows))

    code, color = EXIT_OK, "gray"
    brows = [row("file", cfg.database)]
    try:
        doc, signed = store.load(cfg.database, key)
        age = time.time() - os.stat(cfg.database).st_mtime
        brows += [
            row("created", (doc.get("created") or "?").replace("T", " ")),
            row("host", doc.get("host", "?")),
            row("entries", f"{len(doc['entries'])}  {s('(' + _type_counts(doc['entries']) + ')', 'gray')}"),
            row("size", ui.human_size(os.path.getsize(cfg.database))),
            row("saved", f"{_ago(age)} ago"),
            row("signature", s(f"{s.sym['ok']} valid", "bgreen") if signed
                else s(f"{s.sym['warn']} unsigned", "yellow")),
        ]
    except store.BaselineError as exc:
        if exc.tamper:
            brows.append(row("signature", s(f"{s.sym['fail']} {exc}", "bred")))
            code, color = EXIT_TAMPER, "red"
        else:
            brows.append(row("state", s(f"{s.sym['warn']} none yet, run: driftguard init", "yellow")))
    con.print(ui.box(s, "Baseline", brows, color))
    return code


def _ago(seconds: float) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if seconds >= size:
            return f"{int(seconds // size)} {unit}"
    return f"{int(seconds)} s"


# --- parser -------------------------------------------------------------------

EPILOG = """examples:
  driftguard genkey      create the key that signs the baseline
  driftguard init        take the first snapshot
  driftguard check       compare and alert (exit code 1 on changes)
  driftguard update      review and accept legitimate changes
  driftguard status      show configuration and baseline info
  driftguard check -p /etc --db ./b.json --key ./k   without a config file

exit codes: 0 clean, 1 changes found, 2 error, 3 baseline tampered"""


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", help="config file (default /etc/driftguard/driftguard.conf if present)")
    common.add_argument("-p", "--path", action="append", help="path to monitor (repeatable, overrides config)")
    common.add_argument("-x", "--exclude", action="append", help="extra exclude pattern (repeatable)")
    common.add_argument("--db", help="baseline database file")
    common.add_argument("--key", help="HMAC key file ('' to disable signing)")
    common.add_argument("-q", "--quiet", action="store_true", help="hide read warnings")
    common.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                        help="colored output (default: auto, respects NO_COLOR)")

    p = argparse.ArgumentParser(prog="driftguard", description="File integrity monitor (Tripwire-style).",
                                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"driftguard {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    s = sub.add_parser("genkey", parents=[common], help="create the HMAC key that signs the baseline")
    s.add_argument("--force", action="store_true", help="overwrite an existing key")
    s.set_defaults(func=cmd_genkey)

    s = sub.add_parser("init", parents=[common], help="scan files and create the baseline")
    s.add_argument("--force", action="store_true", help="overwrite an existing baseline")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("check", parents=[common], help="compare files against the baseline and alert")
    s.add_argument("--json", action="store_true", help="print the report as JSON")
    s.add_argument("--no-alert", action="store_true", help="do not send alerts, only print")
    s.add_argument("--update", action="store_true", help="accept changes into the baseline after reporting")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("update", parents=[common], help="review changes and accept them into the baseline")
    s.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    s.add_argument("--force", action="store_true", help="rebuild even if the baseline is missing or invalid")
    s.set_defaults(func=cmd_update)

    s = sub.add_parser("status", parents=[common], help="show configuration and baseline info")
    s.set_defaults(func=cmd_status)
    return p


def _safe_streams() -> None:
    """Never crash on a path the console encoding cannot show (e.g. cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv: Optional[List[str]] = None) -> int:
    _safe_streams()
    args = build_parser().parse_args(argv)
    con = Console(args.color, json_mode=getattr(args, "json", False))
    try:
        cfg = _config(args)
        return args.func(cfg, args, con)
    except (OSError, ValueError, store.BaselineError) as exc:
        con.error(str(exc))
        return EXIT_ERROR
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
