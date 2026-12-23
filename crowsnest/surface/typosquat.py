"""Lookalike domain discovery.

Generates the domains an attacker would register to impersonate yours (a missing
letter, a swapped character, a different ending) and checks which ones actually exist.
A lookalike that resolves, and especially one set up to receive mail, is how phishing
against your customers and staff usually starts. This reads public DNS only; it never
contacts the lookalike's sites.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from .dns import Resolver
from .names import clean

# Two-label public suffixes common enough to keep whole, so example.co.uk splits sensibly.
_MULTI_TLD = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz",
              "co.in", "co.za", "com.br", "com.sg", "co.jp", "com.tr"}
_SWAPS = {"o": "0", "0": "o", "l": "1", "1": "l", "i": "1", "e": "3", "a": "4", "s": "5",
          "b": "8", "g": "9", "z": "2"}
_TLDS = ("com", "net", "org", "co", "io", "app", "online", "site", "xyz", "info", "live",
         "store", "shop", "me", "dev")
_PREFIXES = ("", "www", "secure", "login", "account", "support", "my", "mail")
_WORDS = ("", "-secure", "-login", "-support", "-official", "app", "online", "hq")
MAX_VARIANTS = 180


def _split(domain: str) -> tuple[str, str]:
    """(label-to-mangle, rest). For a.b.example.com this is (example, com) via the apex."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        if ".".join(labels[i:]) in _MULTI_TLD:
            return ".".join(labels[:i]) or labels[0], ".".join(labels[i:])
    if len(labels) >= 2 and ".".join(labels[-2:]) in _MULTI_TLD:
        return labels[-3] if len(labels) >= 3 else labels[0], ".".join(labels[-2:])
    return ".".join(labels[:-1]), labels[-1]


def _mangle(sld: str) -> set[str]:
    out: set[str] = set()
    for i, ch in enumerate(sld):
        out.add(sld[:i] + sld[i + 1:])                      # omission
        out.add(sld[:i] + ch + ch + sld[i:])                # duplication
        if ch in _SWAPS:
            out.add(sld[:i] + _SWAPS[ch] + sld[i + 1:])     # homoglyph
        if i + 1 < len(sld):
            out.add(sld[:i] + sld[i + 1] + ch + sld[i + 2:])  # transposition
    out.add(sld.replace("m", "rn").replace("w", "vv"))       # shape-alike
    if "-" not in sld and len(sld) > 4:
        out.add(sld[:len(sld) // 2] + "-" + sld[len(sld) // 2:])  # hyphenation
    out.discard(sld)
    return {s for s in out if s and len(s) >= 2}


def variants(domain: str) -> list[str]:
    sld, tld = _split(domain)
    base = sld.rsplit(".", 1)[-1] if "." in sld else sld
    out: set[str] = set()
    for twist in _mangle(base):
        out.add(f"{twist}.{tld}")
    for other in _TLDS:
        if other != tld.split(".")[-1]:
            out.add(f"{base}.{other}")
    for word in _WORDS:
        if word:
            out.add(f"{base}{word}.{tld}")
    for prefix in _PREFIXES:
        if prefix:
            out.add(f"{base}-{prefix}.{tld}")
    cleaned = {clean(v) for v in out}
    return sorted(c for c in cleaned if c and c != domain)[:MAX_VARIANTS]


@dataclass
class Lookalike:
    name: str
    ips: list[str]
    has_mx: bool


async def find(resolver: Resolver, domain: str, limit: int = MAX_VARIANTS) -> tuple[list[Lookalike], bool]:
    """Resolving lookalikes, and whether the scan completed (every lookup got an answer)."""
    names = variants(domain)[:limit]
    answers = await asyncio.gather(*(resolver.query(n, "A") for n in names))
    known = all(a.known for a in answers)
    live = [(n, a) for n, a in zip(names, answers) if a.records or a.chain]
    mx = await asyncio.gather(*(resolver.query(n, "MX") for n, _ in live))
    results = [Lookalike(n, a.records, bool(m.records)) for (n, a), m in zip(live, mx)]
    return sorted(results, key=lambda r: (not r.has_mx, r.name)), known
