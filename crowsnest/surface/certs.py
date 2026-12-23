"""Certificate transparency watch.

Every certificate issued for a domain is published to public logs. Reading them tells
you when a new certificate appears, which catches two things early: a service someone
stood up without telling you (shadow IT), and a certificate issued for your name that
you did not request (possible mis-issuance). This never contacts your sites; it reads
the same public logs the name sources already use.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx

from .names import clean, in_domain
from .sources import SourceError, _fetch, _json

MAX_CERTS = 500  # most recent certificates kept in a snapshot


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
        issuer = _issuer(str(row.get("issuer_name", "")))
        serial = str(row.get("serial_number") or "").strip()
        # crt.sh lists one certificate under several log-entry ids, so the id is not a
        # stable identity. The serial is; when it is missing, hash the content instead,
        # never the volatile id, or the same certificate looks new on every run.
        if serial:
            ident = f"{issuer}|{serial}"
        else:
            digest = hashlib.sha1(f"{issuer}|{not_before}|{'|'.join(names)}".encode()).hexdigest()
            ident = "h:" + digest[:16]
        certs.setdefault(ident, Cert(ident, names, issuer, not_before))
    return sorted(certs.values(), key=lambda c: c.not_before, reverse=True)[:MAX_CERTS]


async def recent(client: httpx.AsyncClient, domain: str, days: int = 120) -> tuple[list[Cert], bool]:
    """Certificates issued for the domain in the last `days`. The bool is False when the
    log could not be read, so a run never mistakes an outage for 'no new certificates'.

    crt.sh intermittently answers 200 with an empty body when it is busy. An empty result
    is retried once and only then accepted, so a hiccup does not wipe the baseline and make
    every certificate look new on the following run."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    parsed: list | None = None
    for attempt in range(2):
        try:
            text = await _fetch(client, "https://crt.sh/",
                                params={"q": domain, "output": "json", "exclude": "expired"}, timeout=45)
            parsed = _json(text) if text else []
        except (SourceError, httpx.HTTPError):
            parsed = None
        if isinstance(parsed, list) and parsed:
            return _parse(parsed, domain, cutoff), True
        if attempt == 0:
            await asyncio.sleep(1.0)
    if isinstance(parsed, list):  # a clean response that really was empty
        return [], True
    return [], False
