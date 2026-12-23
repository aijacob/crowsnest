"""Read results from a Nuclei scan (its -jsonl / -json-export output).

Only the file format is shared; crowsnest runs no templates and ships no exploit
engine. Hosts are kept if they are inside the domain, and findings are kept as
unconfirmed, exactly like the BBOT import.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..findings import SEVERITIES, Finding
from .names import clean, in_domain

MAX_BYTES = 200_000_000


def _text(value, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def load(path: str | Path, domain: str) -> tuple[set[str], list[Finding]]:
    path = Path(path)
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path} is larger than {MAX_BYTES // 1_000_000} MB")
    names: set[str] = set()
    findings: list[Finding] = []
    rows = 0
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip().rstrip(",")
            if not line or line in ("[", "]"):
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict) or "template-id" not in event:
                continue
            rows += 1
            host = clean(str(event.get("host") or "").split("://")[-1].split(":")[0].split("/")[0])
            if not host or not in_domain(host, domain):
                continue
            names.add(host)
            info = event.get("info") if isinstance(event.get("info"), dict) else {}
            severity = str(info.get("severity") or "info").lower()
            severity = {"unknown": "info"}.get(severity, severity)
            matched = str(event.get("matched-at") or event.get("matched_at") or "")
            url = matched if matched.startswith(("http://", "https://")) else f"dns://{host}/"
            title = _text(info.get("name") or event.get("template-id"), 100) or "Nuclei finding"
            findings.append(Finding(
                check_id="nuclei", title=title, url=url,
                severity=severity if severity in SEVERITIES else "info",
                evidence=f"Nuclei template {_text(event.get('template-id'), 60)} matched"
                         + (f" at {_text(matched, 200)}" if matched else f" on {host}") + ".",
                remediation="Confirm this by hand before acting on it.",
                confidence="tentative", key=str(event.get("template-id") or title)))
    if not rows:
        raise ValueError(f"{path} has no Nuclei results. Pass its -jsonl output.")
    return names, findings
