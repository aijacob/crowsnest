"""Public records that already know about a domain's hosts.

None of these contact the domain itself. They do tell a third party which domain
you are looking up, which the README says plainly. Every source reports whether it
worked: a source that was down is shown in the report instead of quietly making
the results look smaller.

Sources marked with an environment variable are skipped until you set a key.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

import httpx

from .names import clean, extract, in_domain

MAX_BYTES = 20_000_000


class SourceError(Exception):
    """A source answered, but not usefully. The text never contains a URL or key."""


@dataclass
class SourceResult:
    name: str
    ok: bool
    names: set[str] = field(default_factory=set)
    error: str = ""
    seconds: float = 0.0


async def _fetch(client: httpx.AsyncClient, url: str, *, params=None, headers=None,
                 timeout: float = 30.0, empty=(404,)) -> str:
    """GET with a size cap. Statuses in `empty` mean "nothing known", not failure."""
    chunks, size = [], 0
    async with client.stream("GET", url, params=params, headers=headers, timeout=timeout) as resp:
        if resp.status_code in empty:
            return ""
        if resp.status_code != 200:
            raise SourceError(f"HTTP {resp.status_code}")
        async for chunk in resp.aiter_bytes():
            size += len(chunk)
            if size > MAX_BYTES:
                break
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


def _json(text: str):
    try:
        return json.loads(text) if text else None
    except ValueError as exc:
        raise SourceError("unreadable response") from exc


# ---- no key needed ----

async def crtsh(client, domain, key):
    text = await _fetch(client, "https://crt.sh/", params={"q": domain, "output": "json"}, timeout=45)
    names: set[str] = set()
    for row in _json(text) or []:
        names.update(str(row.get("name_value", "")).split("\n"))
        names.add(str(row.get("common_name", "")))
    return names


async def certspotter(client, domain, key):
    names: set[str] = set()
    after = None
    headers = {"Authorization": f"Bearer {key}"} if key else None
    for _ in range(10):
        params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        if after:
            params["after"] = after
        rows = _json(await _fetch(client, "https://api.certspotter.com/v1/issuances",
                                  params=params, headers=headers)) or []
        for row in rows:
            names.update(row.get("dns_names") or [])
        if len(rows) < 100:
            break
        after = rows[-1].get("id")
    return names


async def hackertarget(client, domain, key):
    text = await _fetch(client, "https://api.hackertarget.com/hostsearch/", params={"q": domain})
    if "API count exceeded" in text:
        raise SourceError("daily free limit reached")
    return {line.split(",")[0] for line in text.splitlines() if "," in line}


async def urlscan(client, domain, key):
    headers = {"API-Key": key} if key else None
    doc = _json(await _fetch(client, "https://urlscan.io/api/v1/search/",
                             params={"q": f"domain:{domain}", "size": "100"}, headers=headers)) or {}
    names: set[str] = set()
    for row in doc.get("results") or []:
        names.add(str((row.get("page") or {}).get("domain", "")))
        names.add(str((row.get("task") or {}).get("domain", "")))
    return names


async def wayback(client, domain, key):
    text = await _fetch(client, "https://web.archive.org/cdx/search/cdx", timeout=45, params={
        "url": f"*.{domain}/*", "fl": "original", "collapse": "urlkey", "limit": "20000"})
    return {line.split("://", 1)[-1].split("/")[0].split(":")[0] for line in text.splitlines()}


async def subdomaincenter(client, domain, key):
    return set(_json(await _fetch(client, "https://api.subdomain.center/",
                                  params={"domain": domain})) or [])


async def anubisdb(client, domain, key):
    rows = _json(await _fetch(client, f"https://anubisdb.com/anubis/subdomains/{domain}",
                              empty=(300, 404)))
    return set(rows) if isinstance(rows, list) else set()


async def rapiddns(client, domain, key):
    return extract(await _fetch(client, f"https://rapiddns.io/subdomain/{domain}",
                                params={"full": "1"}), domain)


async def myssl(client, domain, key):
    doc = _json(await _fetch(client, "https://myssl.com/api/v1/discover_sub_domain",
                             params={"domain": domain})) or {}
    return {str(row.get("domain", "")) for row in doc.get("data") or []}


# ---- free or paid key ----

async def virustotal(client, domain, key):
    names: set[str] = set()
    params = {"limit": "40"}
    for _ in range(25):
        doc = _json(await _fetch(client, f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains",
                                 params=params, headers={"x-apikey": key})) or {}
        names.update(str(row.get("id", "")) for row in doc.get("data") or [])
        cursor = (doc.get("meta") or {}).get("cursor")
        if not cursor:
            break
        params["cursor"] = cursor
    return names


async def securitytrails(client, domain, key):
    doc = _json(await _fetch(client, f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
                             headers={"APIKEY": key})) or {}
    return {f"{label}.{domain}" for label in doc.get("subdomains") or []}


async def otx(client, domain, key):
    doc = _json(await _fetch(
        client, f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
        headers={"X-OTX-API-KEY": key})) or {}
    return {str(row.get("hostname", "")) for row in doc.get("passive_dns") or []}


async def shodan(client, domain, key):
    doc = _json(await _fetch(client, f"https://api.shodan.io/dns/domain/{domain}",
                             params={"key": key})) or {}
    return {f"{label}.{domain}" for label in doc.get("subdomains") or []}


async def chaos(client, domain, key):
    doc = _json(await _fetch(client, f"https://dns.projectdiscovery.io/dns/{domain}/subdomains",
                             headers={"Authorization": key})) or {}
    return {f"{label}.{domain}" for label in doc.get("subdomains") or []}


@dataclass(frozen=True)
class Source:
    name: str
    fetch: Callable[..., Awaitable[set]]
    about: str
    env: str = ""
    needs_key: bool = False


SOURCES: tuple[Source, ...] = (
    Source("crtsh", crtsh, "certificate transparency logs"),
    Source("certspotter", certspotter, "certificate transparency logs", "CERTSPOTTER_API_KEY"),
    Source("hackertarget", hackertarget, "DNS records"),
    Source("urlscan", urlscan, "public page scans", "URLSCAN_API_KEY"),
    Source("wayback", wayback, "archived URLs"),
    Source("subdomaincenter", subdomaincenter, "subdomain index"),
    Source("anubisdb", anubisdb, "subdomain index"),
    Source("rapiddns", rapiddns, "DNS records"),
    Source("myssl", myssl, "certificate index"),
    Source("virustotal", virustotal, "passive DNS", "VIRUSTOTAL_API_KEY", True),
    Source("securitytrails", securitytrails, "passive DNS", "SECURITYTRAILS_API_KEY", True),
    Source("otx", otx, "passive DNS", "OTX_API_KEY", True),
    Source("shodan", shodan, "passive DNS", "SHODAN_API_KEY", True),
    Source("chaos", chaos, "subdomain index", "CHAOS_API_KEY", True),
)


def available(only: list[str] | None = None, env=None) -> list[Source]:
    env = os.environ if env is None else env
    known = {s.name for s in SOURCES}
    unknown = [n for n in only or [] if n not in known]
    if unknown:
        raise ValueError(f"unknown source(s): {', '.join(unknown)}")
    return [s for s in SOURCES
            if (not only or s.name in only) and (not s.needs_key or env.get(s.env))]


async def _run(source: Source, client, domain: str, env) -> SourceResult:
    started, error = time.monotonic(), ""
    for attempt in range(2):
        try:
            raw = await source.fetch(client, domain, env.get(source.env, "") if source.env else "")
            names = {n for n in map(clean, raw) if n and in_domain(n, domain)}
            return SourceResult(source.name, True, names, "", time.monotonic() - started)
        except SourceError as exc:
            error = str(exc)
        except httpx.TimeoutException:
            error = "timed out"
            break
        except httpx.HTTPError as exc:
            error = type(exc).__name__  # never str(exc): it can contain the URL and a key
        except (AttributeError, TypeError, KeyError):
            error = "unexpected response"
            break
        if attempt == 0:
            await asyncio.sleep(1.5)
    return SourceResult(source.name, False, set(), error, time.monotonic() - started)


async def query_all(client, domain: str, only: list[str] | None = None, env=None) -> list[SourceResult]:
    env = os.environ if env is None else env
    return list(await asyncio.gather(*(_run(s, client, domain, env) for s in available(only, env))))
