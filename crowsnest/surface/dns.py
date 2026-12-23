"""DNS over HTTPS with two independent resolvers.

Using HTTPS keeps crowsnest dependency-free and works the same on Windows, macOS,
Linux and locked-down CI runners. The important property is honesty about failure:
"this name does not exist" (NXDOMAIN) and "I could not find out" are different
answers, and only the first may ever be reported as a finding or a removal.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import dataclass, field

import httpx

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
         "AAAA": 28, "SRV": 33, "DS": 43, "CAA": 257}
_NAMES = {v: k for k, v in TYPES.items()}

RESOLVERS = (
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/resolve"),
)
NOERROR, NXDOMAIN, UNKNOWN = 0, 3, -1

_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


@dataclass
class Answer:
    name: str
    rtype: str
    status: int = UNKNOWN
    records: list[str] = field(default_factory=list)
    chain: list[str] = field(default_factory=list)  # CNAME targets, in order
    authenticated: bool = False  # the resolver validated DNSSEC for this answer (AD flag)

    @property
    def known(self) -> bool:
        return self.status in (NOERROR, NXDOMAIN)

    @property
    def nxdomain(self) -> bool:
        return self.status == NXDOMAIN


def _txt(data: str) -> str:
    if data.startswith('"'):
        return "".join(re.sub(r"\\(.)", r"\1", p) for p in _QUOTED.findall(data))
    return data


def _caa(data: str) -> str:
    """Some resolvers return CAA as RFC 3597 hex: `\\# 15 00 05 69 73 ...`."""
    if not data.startswith("\\#"):
        return data
    try:
        raw = bytes.fromhex("".join(data.split()[2:]))
        size = raw[1]
        tag, value = raw[2:2 + size].decode("ascii"), raw[2 + size:].decode("ascii")
        return f'{raw[0]} {tag} "{value}"'
    except (ValueError, IndexError):
        return data


def parse(name: str, rtype: str, doc: dict) -> Answer:
    """Turn a JSON DNS response into an Answer. Anything malformed is UNKNOWN."""
    ans = Answer(name, rtype)
    status = doc.get("Status")
    if status not in (NOERROR, NXDOMAIN):
        return ans
    ans.status = status
    ans.authenticated = bool(doc.get("AD"))
    for rec in doc.get("Answer") or []:
        if not isinstance(rec, dict) or not isinstance(rec.get("data"), str):
            continue
        kind, data = _NAMES.get(rec.get("type")), rec["data"].strip()
        if kind == "CNAME":
            ans.chain.append(data.rstrip(".").lower())
        if kind != rtype:
            continue
        if kind == "TXT":
            data = _txt(data)
        elif kind == "CAA":
            data = _caa(data)
        elif kind in ("CNAME", "NS", "PTR", "MX", "SRV"):
            data = data.rstrip(".").lower()
        ans.records.append(data)
    return ans


class Resolver:
    """Caching resolver. `transport` lets tests answer without a network."""

    def __init__(self, client: httpx.AsyncClient, concurrency: int = 25, resolvers=RESOLVERS):
        self._client = client
        self._sem = asyncio.Semaphore(concurrency)
        self._cache: dict[tuple[str, str], asyncio.Task] = {}
        self._resolvers = resolvers
        self.queries = 0

    async def _ask(self, base: str, name: str, rtype: str) -> Answer:
        for attempt in range(2):
            try:
                async with self._sem:
                    self.queries += 1
                    resp = await self._client.get(
                        base, params={"name": name, "type": rtype},
                        headers={"accept": "application/dns-json"}, timeout=8.0,
                    )
                if resp.status_code == 200:
                    ans = parse(name, rtype, resp.json())
                    if ans.known:
                        return ans
            except (httpx.HTTPError, ValueError, AttributeError):
                pass
            if attempt == 0:
                await asyncio.sleep(0.2)
        return Answer(name, rtype)

    async def _lookup(self, name: str, rtype: str) -> Answer:
        first = await self._ask(self._resolvers[0][1], name, rtype)
        if first.known and not first.nxdomain:
            return first
        # A missing name is a strong claim, so it needs a second opinion.
        second = await self._ask(self._resolvers[1][1], name, rtype)
        if first.nxdomain:
            return first if second.nxdomain else second
        return second if not second.nxdomain else Answer(name, rtype)

    async def query(self, name: str, rtype: str) -> Answer:
        key = (name, rtype)
        if key not in self._cache:
            self._cache[key] = asyncio.ensure_future(self._lookup(name, rtype))
        return await self._cache[key]

    async def reverse(self, ip: str) -> list[str]:
        ans = await self.query(ipaddress.ip_address(ip).reverse_pointer, "PTR")
        return ans.records
