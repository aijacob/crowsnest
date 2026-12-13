"""Scan diffing and retest filtering.

Operates on finding dicts (as produced by the JSON reporter). Identity is the
finding fingerprint, so a finding is "the same" across scans when its check,
normalized URL, and key match.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Diff:
    new: list[dict] = field(default_factory=list)
    fixed: list[dict] = field(default_factory=list)
    unchanged: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "summary": {
                "new": len(self.new),
                "fixed": len(self.fixed),
                "unchanged": len(self.unchanged),
            },
            "new": self.new,
            "fixed": self.fixed,
            "unchanged": self.unchanged,
        }


def _index(findings: list[dict]) -> dict[str, dict]:
    return {f["fingerprint"]: f for f in findings}


def diff(baseline: list[dict], current: list[dict]) -> Diff:
    b, c = _index(baseline), _index(current)
    d = Diff()
    for fp, f in c.items():
        (d.unchanged if fp in b else d.new).append(f)
    for fp, f in b.items():
        if fp not in c:
            d.fixed.append(f)
    return d


def retest_new(baseline: list[dict], current: list[dict]) -> list[dict]:
    """Keep only current findings that are not present in the baseline."""
    b = _index(baseline)
    return [f for f in current if f["fingerprint"] not in b]


def load_findings(path: str | Path) -> list[dict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(doc, dict) and "findings" in doc:
        return doc["findings"]
    if isinstance(doc, list):
        return doc
    raise ValueError(f"{path}: not a crowsnest JSON report")
