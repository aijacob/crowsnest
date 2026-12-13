"""Scan engine.

Async, bounded-concurrency. For each in-scope target it fetches the page once,
runs every passive check against that response, then runs active checks (each
making its own authorized probes). Findings are deduplicated by fingerprint.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import httpx

from .audit import AuditLog
from .checks import ALL_CHECKS, Check
from .findings import Finding, dedupe
from .http import ScopedClient
from .scope import Scope, ScopeError


@dataclass
class ScanResult:
    targets: list[str]
    findings: list[Finding]
    errors: list[dict] = field(default_factory=list)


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
    ):
        self.scope = scope
        self.audit = audit
        self.checks = checks if checks is not None else [c() for c in ALL_CHECKS]
        self.concurrency = concurrency
        self.rate_per_sec = rate_per_sec
        self.auth_headers = auth_headers
        self.auth_cookies = auth_cookies
        self.cve_enabled = cve_enabled

    async def _scan_one(self, client: ScopedClient, url: str, out: list[Finding], errors: list[dict]) -> None:
        try:
            base = await client.get(url)
        except ScopeError as exc:
            errors.append({"url": url, "error": f"out_of_scope: {exc}"})
            return
        except httpx.HTTPError as exc:
            errors.append({"url": url, "error": f"fetch_failed: {type(exc).__name__}"})
            return

        for check in self.checks:
            try:
                if check.mode == "passive":
                    out.extend(check.analyze(url, base))
                else:
                    out.extend(await check.probe(client, url))
            except ScopeError as exc:
                errors.append({"url": url, "check": check.id, "error": f"out_of_scope: {exc}"})
            except httpx.HTTPError as exc:
                errors.append({"url": url, "check": check.id, "error": type(exc).__name__})

    async def scan(self, targets: list[str]) -> ScanResult:
        # Authorize every target up front; refuse the whole run on any violation.
        for url in targets:
            self.scope.check(url)

        self.audit.scan_started(targets, sorted(self.scope.hosts))
        findings: list[Finding] = []
        errors: list[dict] = []
        sem = asyncio.Semaphore(self.concurrency)

        async with ScopedClient(
            self.scope, self.audit, self.rate_per_sec,
            auth_headers=self.auth_headers, auth_cookies=self.auth_cookies,
        ) as client:
            async def worker(u: str) -> None:
                async with sem:
                    await self._scan_one(client, u, findings, errors)

            await asyncio.gather(*(worker(u) for u in targets))

        if self.cve_enabled:
            from .cve import enrich
            findings.extend(enrich(findings))

        result = ScanResult(targets=targets, findings=dedupe(findings), errors=errors)
        self.audit.scan_finished(len(result.findings))
        return result
