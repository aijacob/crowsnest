"""Finding model.

A finding is only as good as the evidence attached to it. Every finding here
carries `evidence`: the actual observed values (header contents, status codes,
redirect chains) that a human can reproduce with a single request. The scanner
never reports a weakness it cannot show.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def normalize_url(url: str) -> str:
    """Drop fragments and default ports so identical findings fingerprint alike."""
    parts = urlsplit(url)
    netloc = parts.netloc
    if (parts.scheme == "http" and netloc.endswith(":80")) or (
        parts.scheme == "https" and netloc.endswith(":443")
    ):
        netloc = netloc.rsplit(":", 1)[0]
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    url: str
    evidence: str
    remediation: str
    confidence: str = "firm"  # firm | tentative
    key: str = ""  # distinguishes multiple findings from one check on one url

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity: {self.severity!r}")

    @property
    def fingerprint(self) -> str:
        raw = f"{self.check_id}|{normalize_url(self.url)}|{self.key}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity,
            "url": self.url,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "confidence": self.confidence,
            "fingerprint": self.fingerprint,
        }


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[str, Finding] = {}
    for f in findings:
        seen.setdefault(f.fingerprint, f)
    return sorted(
        seen.values(),
        key=lambda f: (-_SEV_RANK[f.severity], f.url, f.check_id),
    )
