"""Risks you have looked at and decided to live with, for now.

    accepted:
      - fingerprint: 3f1c...        # from the JSON report
        reason: Marketing needs this script until the relaunch
        until: 2027-03-31
      - check: caa                  # or a check id, optionally only for one address
        url: https://shop.example.com/
        reason: Handled by the hosting company
        until: 2027-06-30

A reason and an end date are required, and an end date can be a year away at most: something accepted forever is
something forgotten. The report always says how many findings were left out, and an entry that has run out stops
working by itself.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

from .config import _load
from .findings import normalize_url

LONGEST = timedelta(days=366)


class AcceptedError(ValueError):
    pass


@dataclass(frozen=True)
class Entry:
    reason: str
    until: date
    fingerprint: str = ""
    check: str = ""
    url: str = ""

    def covers(self, finding: dict) -> bool:
        if self.fingerprint:
            return finding["fingerprint"] == self.fingerprint
        return finding["check_id"] == self.check and (
            not self.url or normalize_url(finding["url"]) == normalize_url(self.url))


def load(path: str | Path, today: date) -> tuple[list[Entry], list[Entry]]:
    """(entries in force, entries that ran out)."""
    try:
        rows = _load(path).get("accepted")
    except (OSError, ValueError, AttributeError) as exc:
        raise AcceptedError(f"cannot read {path}: {exc}") from exc
    except Exception as exc:  # yaml's own error type, when yaml is installed
        raise AcceptedError(f"{path} is not valid YAML: {str(exc).splitlines()[0]}") from exc
    if not isinstance(rows, list):
        raise AcceptedError(f"{path}: expected a list under 'accepted'")
    live, over = [], []
    for number, row in enumerate(rows, 1):
        row = row if isinstance(row, dict) else {}
        reason, until = str(row.get("reason") or "").strip(), row.get("until")
        fingerprint, check = str(row.get("fingerprint") or ""), str(row.get("check") or "")
        if not reason:
            raise AcceptedError(f"{path}: entry {number} needs a reason")
        if bool(fingerprint) == bool(check):
            raise AcceptedError(f"{path}: entry {number} needs a fingerprint or a check, and only one of them")
        try:
            until = until if isinstance(until, date) else date.fromisoformat(str(until))
            until = date(until.year, until.month, until.day)
        except ValueError:
            raise AcceptedError(f"{path}: entry {number} needs an end date, such as until: {today + timedelta(days=90)}")
        if until - today > LONGEST:
            raise AcceptedError(f"{path}: entry {number} ends in {until.year}. Pick a date within a year.")
        entry = Entry(reason, until, fingerprint, check, str(row.get("url") or ""))
        (live if until >= today else over).append(entry)
    return live, over


def split(findings: list[dict], entries: list[Entry]) -> tuple[list[dict], list[dict]]:
    """(findings to report, accepted findings with the reason and end date)."""
    keep, accepted = [], []
    for f in findings:
        entry = next((e for e in entries if e.covers(f)), None)
        if entry:
            accepted.append({**f, "accepted": {"reason": entry.reason, "until": entry.until.isoformat()}})
        else:
            keep.append(f)
    return keep, accepted
