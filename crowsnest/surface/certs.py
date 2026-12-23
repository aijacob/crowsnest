"""Certificate transparency watch.

Every certificate issued for a domain is published to public logs. Reading them tells
you when a new certificate appears, which catches two things early: a service someone
stood up without telling you (shadow IT), and a certificate issued for your name that
you did not request (possible mis-issuance). This never contacts your sites; it reads
the same public logs the name sources already use.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx

from .names import clean, in_domain
from .sources import SourceError, _fetch, _json

MAX_ROWS = 2000


@dataclass(frozen=True)
class Cert:
    ident: str          # stable across runs: issuer + serial
    names: tuple[str, ...]
    issuer: str
    not_before: str     # ISO date

    def to_dict(self) -> dict:
        return {"id": self.ident, "names": list(self.names), "issuer": self.issuer,
                "not_before": self.not_before}


def _issuer(name: str) -> str:
    for part in name.split(","):
        part = part.strip()
        if part.upper().startswith("O="):
            return part[2:].strip('"')[:60]
    return name[:60]


def _parse(rows: list, domain: str, cutoff: datetime) -> list[Cert]:
    certs: dict[str, Cert] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        not_before = str(row.get("not_before", ""))[:10]
        try:
            when = datetime.fromisoformat(not_before).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if when < cutoff:
            continue
        names = tuple(sorted({n for n in (clean(x) for x in str(row.get("name_value", "")).split("\n"))
                              if n and in_domain(n, domain)}))
        if not names:
            continue
        serial = str(row.get("serial_number") or row.get("id") or "")
        issuer = _issuer(str(row.get("issuer_name", "")))
        ident = f"{issuer}|{serial}"
        certs.setdefault(ident, Cert(ident, names, issuer, not_before))
    return sorted(certs.values(), key=lambda c: c.not_before, reverse=True)


async def recent(client: httpx.AsyncClient, domain: str, days: int = 120) -> tuple[list[Cert], bool]:
    """Certificates issued for the domain in the last `days`. The bool is False when the
    log could not be read, so a run never mistakes an outage for 'no new certificates'."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        text = await _fetch(client, "https://crt.sh/",
                            params={"q": domain, "output": "json", "exclude": "expired"}, timeout=45)
    except (SourceError, httpx.HTTPError):
        return [], False
    rows = _json(text) if text else []
    if not isinstance(rows, list):
        return [], False
    return _parse(rows[:MAX_ROWS], domain, cutoff), True
