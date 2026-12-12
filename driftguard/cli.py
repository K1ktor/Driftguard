"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__, alerts, store
from .config import Config, load_config
from .diff import compare, format_text
from .scanner import scan

EXIT_OK = 0
EXIT_CHANGES = 1
EXIT_ERROR = 2
EXIT_TAMPER = 3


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


def _scan(cfg: Config, quiet: bool):
    errors: List[str] = []
    entries = scan(cfg.include, cfg.exclude, cfg.one_file_system, errors)
    if errors and not quiet:
        print(f"warning: {len(errors)} path(s) could not be read fully:", file=sys.stderr)
        for e in errors[:20]:
            print(f"  {e}", file=sys.stderr)
        if len(errors) > 20:
            print(f"  ... and {len(errors) - 20} more", file=sys.stderr)
    return entries


def _use_color(args) -> bool:
    if args.color == "always":
        return True
    if args.color == "never" or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _warn_unsigned(key) -> None:
    if key is None:
        print("warning: no key file, the baseline is not signed "
              "(run 'driftguard genkey' to protect it)", file=sys.stderr)


def cmd_genkey(cfg: Config, args) -> int:
    if not cfg.key_file:
        print("error: no key file configured (use --key PATH)", file=sys.stderr)
        return EXIT_ERROR
    store.generate_key(cfg.key_file, force=args.force)
    print(f"Key written to {cfg.key_file} (mode 600). Keep a copy off this machine.")
    return EXIT_OK


def cmd_init(cfg: Config, args) -> int:
    if os.path.exists(cfg.database) and not args.force:
        print(f"error: baseline already exists at {cfg.database} "
              "(use 'driftguard update' or 'init --force')", file=sys.stderr)
        return EXIT_ERROR
    key = store.read_key(cfg.key_file)
    _warn_unsigned(key)
    entries = _scan(cfg, args.quiet)
    store.save(cfg.database, entries, cfg.include, key)
    print(f"Baseline created: {len(entries)} entries -> {cfg.database}")
    return EXIT_OK


def cmd_check(cfg: Config, args) -> int:
    key = store.read_key(cfg.key_file)
    try:
        doc, _signed = store.load(cfg.database, key)
    except store.BaselineError as exc:
        msg = f"ALERT: {exc}"
        tamper = exc.tamper
        if args.json:
            print(json.dumps({"status": "tamper" if tamper else "error", "error": str(exc)}))
        else:
            print(msg, file=sys.stderr)
        if tamper and not args.no_alert:
            alerts.send(cfg, alerts.build_payload("tamper", msg, {"error": str(exc)}), msg)
        return EXIT_TAMPER if tamper else EXIT_ERROR

    if key is None and not args.quiet:
        _warn_unsigned(key)
    current = _scan(cfg, args.quiet)
    report = compare(doc["entries"], current, cfg.compare_fields)
    text = format_text(report)  # plain text for alerts

    if args.json:
        print(json.dumps({"status": "clean" if report.clean else "changes",
                          "baseline_created": doc.get("created"), **report.to_dict()}, indent=2))
    else:
        print(format_text(report, color=_use_color(args)))

    if not report.clean and not args.no_alert:
        summary = text.splitlines()[0]
        errors = alerts.send(cfg, alerts.build_payload("changes", summary, report.to_dict()), text)
        for e in errors:
            print(f"warning: alert delivery failed: {e}", file=sys.stderr)

    if args.update and not report.clean:
        store.save(cfg.database, current, cfg.include, key)
        print(f"Baseline updated: {len(current)} entries.")

    return EXIT_OK if report.clean else EXIT_CHANGES


def cmd_update(cfg: Config, args) -> int:
    key = store.read_key(cfg.key_file)
    old = {}
    try:
        old = store.load(cfg.database, key)[0]["entries"]
    except store.BaselineError as exc:
        if not args.force:
            print(f"error: {exc} (use --force to rebuild anyway)", file=sys.stderr)
            return EXIT_ERROR
    _warn_unsigned(key)
    current = _scan(cfg, args.quiet)
    report = compare(old, current, cfg.compare_fields)
    print(format_text(report, color=_use_color(args)).replace("ALERT: ", "Accepting: "))
    if not args.yes and not report.clean:
        answer = input("Accept these changes into the baseline? [y/N] ").strip().lower()
        if answer not in ("y", "yes", "t", "tak"):
            print("Aborted, baseline unchanged.")
            return EXIT_ERROR
    store.save(cfg.database, current, cfg.include, key)
    print(f"Baseline updated: {len(current)} entries -> {cfg.database}")
    return EXIT_OK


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

    p = argparse.ArgumentParser(prog="driftguard", description="File integrity monitor (Tripwire-style).")
    p.add_argument("--version", action="version", version=f"driftguard {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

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

    s = sub.add_parser("update", parents=[common], help="show changes and accept them into the baseline")
    s.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    s.add_argument("--force", action="store_true", help="rebuild even if the baseline is missing or invalid")
    s.set_defaults(func=cmd_update)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = _config(args)
        return args.func(cfg, args)
    except (OSError, ValueError, store.BaselineError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130
