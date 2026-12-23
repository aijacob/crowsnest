"""Read results from a BBOT scan (its output.json, one event per line).

Only the file format is shared: crowsnest contains no BBOT code. Names are kept if
they are inside the domain and are then resolved here like any other. Findings are
kept as unconfirmed.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..findings import SEVERITIES, Finding
from .names import clean, in_domain

MAX_BYTES = 500_000_000


def _text(value, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def load(path: str | Path, domain: str) -> tuple[set[str], list[Finding]]:
    path = Path(path)
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path} is larger than {MAX_BYTES // 1_000_000} MB")
    names: set[str] = set()
    findings: list[Finding] = []
    events = 0
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict) or "type" not in event:
                continue
            events += 1
            host = clean(str(event.get("host") or ""))
            if not host or not in_domain(host, domain):
                continue
            names.add(host)
            if event["type"] not in ("FINDING", "VULNERABILITY"):
                continue
            data = event.get("data_json") or event.get("data")
            data = data if isinstance(data, dict) else {"description": data}
            severity = str(data.get("severity") or "info").lower()
            title = _text(data.get("name") or data.get("description"), 100) or "BBOT finding"
            url = str(data.get("url") or "")
            findings.append(Finding(
                check_id="bbot", title=title, url=url if url.startswith(("http://", "https://")) else f"dns://{host}/",
                severity=severity if severity in SEVERITIES else "info",
                evidence=f"BBOT ({_text(event.get('module'), 40)}): {_text(data.get('description'), 400) or title}",
                remediation="Confirm this by hand before acting on it.",
                confidence="tentative", key=title))
    if not events:
        raise ValueError(f"{path} has no BBOT events. Pass the scan's output.json.")
    return names, findings
