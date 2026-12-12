"""Compare a baseline with the current state."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple


@dataclass
class Change:
    path: str
    # field -> (old, new)
    fields: Dict[str, Tuple[object, object]]


@dataclass
class Report:
    added: List[str] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)
    modified: List[Change] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (self.added or self.removed or self.modified)

    @property
    def total(self) -> int:
        return len(self.added) + len(self.removed) + len(self.modified)

    def to_dict(self) -> Dict:
        return {
            "added": self.added,
            "removed": self.removed,
            "modified": [
                {"path": c.path, "changes": {k: {"old": o, "new": n} for k, (o, n) in c.fields.items()}}
                for c in self.modified
            ],
        }


def compare(old: Dict[str, Dict], new: Dict[str, Dict], fields: List[str]) -> Report:
    report = Report()
    old_paths, new_paths = set(old), set(new)
    report.added = sorted(new_paths - old_paths)
    report.removed = sorted(old_paths - new_paths)

    for path in sorted(old_paths & new_paths):
        a, b = old[path], new[path]
        changed = {}
        for f in fields:
            if a.get(f) != b.get(f):
                changed[f] = (a.get(f), b.get(f))
        if changed:
            report.modified.append(Change(path, changed))
    return report


def format_text(report: Report) -> str:
    if report.clean:
        return "OK: no changes since the baseline."
    lines = [
        f"ALERT: {report.total} change(s) since the baseline "
        f"({len(report.modified)} modified, {len(report.added)} added, {len(report.removed)} removed)",
    ]
    for c in report.modified:
        lines.append(f"  [MODIFIED] {c.path}")
        for f, (o, n) in c.fields.items():
            lines.append(f"      {f}: {_short(o)} -> {_short(n)}")
    for p in report.added:
        lines.append(f"  [ADDED]    {p}")
    for p in report.removed:
        lines.append(f"  [REMOVED]  {p}")
    return "\n".join(lines)


def _short(value: object) -> str:
    if isinstance(value, str) and len(value) == 64:
        return value[:16] + "…"
    return repr(value) if value is None else str(value)
