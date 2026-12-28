"""Scan engine.

Async, bounded-concurrency. For each in-scope target it fetches the page once,
runs every passive check against that response, then runs active checks (each
making its own authorized probes). Findings are deduplicated by fingerprint.

With `pages` above 1 it also follows links within the same host, up to that many
pages, honoring robots.txt. Site-wide checks still run once per host; only checks
marked `per_page` run on the extra pages.
"""

from __future__ import annotations

import asyncio
import re
import urllib.robotparser
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from .audit import AuditLog
from .checks import ALL_CHECKS, Check
from .checks import _htmlutil as H
from .findings import Finding, dedupe, normalize_url
from .http import USER_AGENT, ScopedClient
from .scope import Scope, ScopeError

# Links that could change something or end a session are never followed.
_LEAVE_ALONE = re.compile(
    r"(?:log|sign)[_-]?(?:out|off)|unsubscribe|delete|remove|destroy|cancel|add-to-cart|"
    r"[?&](?:action|add|do|delete|remove)=|/cart|/checkout", re.IGNORECASE)
_NOT_A_PAGE = re.compile(
    r"\.(?:jpe?g|png|gif|webp|avif|svg|ico|css|js|mjs|map|json|xml|pdf|zip|gz|rar|7z|dmg|exe|apk|"
    r"mp[34]|webm|mov|woff2?|ttf|eot|docx?|xlsx?|pptx?)$", re.IGNORECASE)


@dataclass
class ScanResult:
    targets: list[str]
    findings: list[Finding]
    errors: list[dict] = field(default_factory=list)
    # What finished: (host, check_id) for site-wide checks, (url, check_id) for pages.
    completed: set[tuple[str, str]] = field(default_factory=set)
    # What a reader has to know before trusting a clean result.
    notes: list[str] = field(default_factory=list)


class Engine:
    def __init__(
        self,
        scope: Scope,
        audit: AuditLog,
        checks: list[Check] | None = None,
        concurrency: int = 8,
        rate_per_sec: float = 5.0,
        auth_headers: dict | None = None,
        auth_cookies: dict | None = None,
        cve_enabled: bool = False,
        pages: int = 1,
        look_only: set[str] | None = None,
        revisit: dict[str, list[str]] | None = None,
        observer: Callable[[str, httpx.Response], None] | None = None,
        siblings: set[str] | None = None,
        rate_per_host: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        """`look_only` hosts get one page view and passive checks, nothing more.
        `revisit` lists pages per host to fetch again even if nothing links to them.
        `observer` sees every page fetched, with the target it was fetched for.
        `siblings` are hosts scanned in their own right: a target that only redirects to
        one isn't blamed for that page's problems a second time."""
        self.scope = scope
        self.audit = audit
        self.checks = checks if checks is not None else [c() for c in ALL_CHECKS]
        self.concurrency = concurrency
        self.rate_per_sec = rate_per_sec
        self.auth_headers = auth_headers
        self.auth_cookies = auth_cookies
        self.cve_enabled = cve_enabled
        self._libraries: dict[tuple[str, str], tuple[str, str]] = {}  # (npm name, version) -> (page, script)
        self.pages = pages
        self.look_only = look_only or set()
        self.revisit = revisit or {}
        self.observer = observer
        for check in self.checks:
            check.observe = observer
        self.siblings = siblings or set()
        self.rate_per_host = rate_per_host
        self.transport = transport

    def _observe(self, url: str, response: httpx.Response) -> None:
        if self.cve_enabled and H.is_html(response):
            from .advisories import cdn_packages
            for name, version, src in cdn_packages(H.script_sources(H.body_text(response))):
                self._libraries.setdefault((name, version), (url, src))
        if self.observer:
            self.observer(url, response)

    async def _run_check(self, client: ScopedClient, check: Check, url: str,
                         response: httpx.Response | None, result: ScanResult) -> None:
        try:
            if check.mode == "passive":
                found = check.analyze(url, response)
            else:
                found = await check.probe(client, url)
        except ScopeError as exc:
            result.errors.append({"url": url, "check": check.id, "error": f"out_of_scope: {exc}"})
            return
        except httpx.HTTPError as exc:
            result.errors.append({"url": url, "check": check.id, "error": type(exc).__name__})
            return
        except Exception as exc:  # noqa: BLE001 - one odd page must not end the scan for every other site
            result.errors.append({"url": url, "check": check.id, "error": f"check_failed: {type(exc).__name__}"})
            return
        result.findings.extend(found)
        where = normalize_url(url) if check.per_page else (urlsplit(url).hostname or "")
        result.completed.add((where, check.id))

    async def _fetch_base(self, client: ScopedClient, url: str, result: ScanResult) -> httpx.Response | None:
        try:
            return await client.get(url)
        except ScopeError as exc:
            result.errors.append({"url": url, "error": f"out_of_scope: {exc}"})
            if self.observer and self.scope.allows(url):
                # The target itself is fine; it redirects somewhere we may not go.
                try:
                    self._observe(url, await client.get(url, follow=False))
                except (httpx.HTTPError, ScopeError):
                    pass
        except httpx.HTTPError as exc:
            result.errors.append({"url": url, "error": f"fetch_failed: {type(exc).__name__}"})
        return None

    async def _scan_one(self, client: ScopedClient, url: str, result: ScanResult) -> None:
        base = await self._fetch_base(client, url, result)
        host = urlsplit(url).hostname or ""
        look_only = host in self.look_only
        if base is None:
            # A bad certificate stops the page loading, and is itself the finding.
            for check in self.checks:
                if check.id == "tls-config" and not look_only and self.scope.allows(url):
                    await self._run_check(client, check, url, None, result)
            return
        self._observe(url, base)
        if base.status_code >= 400:
            result.notes.append(f"{url} answered HTTP {base.status_code}, so only that error page was checked. A "
                                "firewall may be refusing the scanner.")
        landed = base.request.url.host
        moved = landed != host and landed in self.siblings
        for check in self.checks:
            if look_only and check.mode == "active":
                continue
            if moved and (check.mode == "passive" or check.per_page or check.id == "exposed-secret"):
                result.completed.add((normalize_url(url) if check.per_page else host, check.id))
                continue
            await self._run_check(client, check, url, base, result)
        if self.pages > 1 and not look_only:
            await self._crawl(client, url, base, result)

    async def _robots(self, client: ScopedClient, url: str) -> urllib.robotparser.RobotFileParser:
        parser = urllib.robotparser.RobotFileParser()
        parser.parse([])
        try:
            resp = await client.get(urljoin(url, "/robots.txt"), max_body=500_000)
        except (httpx.HTTPError, ScopeError):
            return parser
        if resp.status_code == 200 and not H.is_html(resp):
            self._observe(url, resp)
            parser.parse(resp.text.splitlines())
        return parser

    async def _crawl(self, client: ScopedClient, start: str, base: httpx.Response, result: ScanResult) -> None:
        final = str(base.request.url)
        if urlsplit(final).hostname != urlsplit(start).hostname:
            return  # it redirects to another host, which is scanned as itself
        host = urlsplit(final).netloc
        robots = await self._robots(client, final)
        page_checks = [c for c in self.checks if c.per_page]
        seen = {normalize_url(start), normalize_url(final)}
        must = [u for u in self.revisit.get(urlsplit(start).hostname or "", []) if urlsplit(u).netloc == host]
        queue = list(must)

        def enqueue(page_url: str, response: httpx.Response) -> None:
            if not H.is_html(response):
                return
            for attr, link in H.iter_attr_urls(H.body_text(response)):
                if attr != "href" or link.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
                    continue
                try:
                    target = urljoin(page_url, link.replace("&amp;", "&")).split("#")[0]
                    parts = urlsplit(target)
                except ValueError:
                    continue
                if (parts.scheme in ("http", "https") and parts.netloc == host and len(target) < 1000
                        and not _NOT_A_PAGE.search(parts.path) and not _LEAVE_ALONE.search(target)):
                    queue.append(target)

        enqueue(final, base)
        budget = self.pages - 1 + len(must)
        while queue and budget > 0:
            url = queue.pop(0)
            if normalize_url(url) in seen or not robots.can_fetch(USER_AGENT, url):
                continue
            seen.add(normalize_url(url))
            budget -= 1
            try:
                resp = await client.get(url)
            except ScopeError:
                continue
            except httpx.HTTPError as exc:
                result.errors.append({"url": url, "error": f"fetch_failed: {type(exc).__name__}"})
                continue
            self._observe(start, resp)
            for check in page_checks:
                await self._run_check(client, check, url, resp, result)
            enqueue(str(resp.request.url), resp)

    async def scan(self, targets: list[str]) -> ScanResult:
        # Authorize every target up front; refuse the whole run on any violation.
        for url in targets:
            await asyncio.to_thread(self.scope.check, url)

        self.audit.scan_started(targets, sorted(self.scope.hosts))
        result = ScanResult(targets=targets, findings=[])
        sem = asyncio.Semaphore(self.concurrency)

        async with ScopedClient(
            self.scope, self.audit, self.rate_per_sec,
            auth_headers=self.auth_headers, auth_cookies=self.auth_cookies, transport=self.transport,
            rate_per_host=self.rate_per_host,
        ) as client:
            async def worker(u: str) -> None:
                async with sem:
                    await self._scan_one(client, u, result)

            await asyncio.gather(*(worker(u) for u in targets))

        if self.cve_enabled:
            from .advisories import enrich_live
            async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, transport=self.transport) as public:
                extra, failed = await enrich_live(public, result.findings, self._libraries)
            result.findings.extend(extra)
            result.errors.extend({"url": source, "error": f"lookup_failed: {why}"} for source, why in failed)

        result.findings = dedupe(result.findings)
        self.audit.scan_finished(len(result.findings))
        return result
