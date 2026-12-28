"""CVE enrichment (informational, non-exploit).

Maps a disclosed product+version (e.g. a `Server: nginx/1.21.0` banner) to known
CVEs from a local dataset and raises an informational finding. It ships a small
seed dataset; refresh it from a real NVD/OSV export with `load_db(path)`.

This is awareness, not exploitation: crowsnest reports that a version is
associated with known CVEs. It never fetches, builds, or runs exploit code.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .findings import Finding

_SEED = Path(__file__).parent / "data" / "cve_seed.json"
# Matches "nginx/1.21.0", "Apache/2.4.49 (Unix)", "PHP/7.4.1"
_BANNER_RE = re.compile(r"([A-Za-z][A-Za-z0-9_+-]*)/(\d+(?:\.\d+){1,3})")


def _version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split(".") if p.isdigit())


def load_db(path: str | Path | None = None) -> list[dict]:
    p = Path(path) if path else _SEED
    data = json.loads(p.read_text(encoding="utf-8"))
    return data.get("entries", data if isinstance(data, list) else [])


def match(product: str, version: str, db: list[dict]) -> list[dict]:
    product = product.lower()
    ver = _version_tuple(version)
    hits = []
    for e in db:
        if e.get("product", "").lower() != product:
            continue
        fixed = _version_tuple(str(e.get("fixed_in", "0")))
        if ver and fixed and ver < fixed:
            hits.append(e)
    return hits


def _extract(evidence: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in _BANNER_RE.finditer(evidence or "")]


def enrich(findings: list[Finding], db: list[dict] | None = None) -> list[Finding]:
    """Return NEW informational findings for any disclosed version with known CVEs.
    Inspects existing findings' evidence for product/version banners."""
    if db is None:
        db = load_db()
    out: list[Finding] = []
    seen: set[str] = set()
    for f in findings:
        for product, version in _extract(f.evidence):
            hits = match(product, version, db)
            if not hits:
                continue
            key = f"{product}/{version}@{f.url}"
            if key in seen:
                continue
            seen.add(key)
            hits = sorted(hits, key=lambda h: not h.get("known_exploited"))
            ids = ", ".join(h["cve"] for h in hits)
            used = [h["cve"] for h in hits if h.get("known_exploited")]
            attacked = f"Attackers are known to use {', '.join(used)} (CISA's list). " if used else ""
            worst = _worst_severity([h.get("severity", "info") for h in hits])
            out.append(
                Finding(
                    check_id="cve-known",
                    title=f"{product} {version} has known CVEs",
                    severity=worst,
                    url=f.url,
                    evidence=f"Disclosed {product}/{version} matches seed-DB CVEs: {ids}. {attacked}"
                    "Confirm against an authoritative advisory for your exact build.",
                    remediation=f"Upgrade {product} to a fixed release and re-scan.",
                    confidence="tentative",
                    key=f"{product}:{version}",
                )
            )
    return out


_ORDER = ["info", "low", "medium", "high", "critical"]


def _worst_severity(sevs: list[str]) -> str:
    best = 0
    for s in sevs:
        if s in _ORDER:
            best = max(best, _ORDER.index(s))
    return _ORDER[best]
