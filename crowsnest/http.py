"""Scope-enforcing async HTTP client.

Thin wrapper over httpx that (1) checks scope before every request, including on
each hop of a redirect chain, (2) logs to the audit trail, and (3) rate-limits
politely. It sends an honest User-Agent and performs no TLS fingerprint or header
evasion. Redirects are followed manually so each hop is re-authorized.
"""

from __future__ import annotations

import asyncio
import time

import httpx

from .audit import AuditLog
from .scope import Scope, ScopeError

USER_AGENT = "crowsnest/0.1 (+https://github.com/aijacob/crowsnest; authorized-testing-only)"


class RateLimiter:
    def __init__(self, rate_per_sec: float):
        self._min_interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self._last = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if self._min_interval <= 0:
            return
        async with self._lock:
            delta = time.monotonic() - self._last
            if delta < self._min_interval:
                await asyncio.sleep(self._min_interval - delta)
            self._last = time.monotonic()


class ScopedClient:
    def __init__(
        self,
        scope: Scope,
        audit: AuditLog,
        rate_per_sec: float = 5.0,
        timeout: float = 15.0,
        max_redirects: int = 5,
        auth_headers: dict | None = None,
        auth_cookies: dict | None = None,
    ):
        self.scope = scope
        self.audit = audit
        self.limiter = RateLimiter(rate_per_sec)
        self.max_redirects = max_redirects
        headers = {"User-Agent": USER_AGENT}
        if auth_headers:
            headers.update(auth_headers)
        self._client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            headers=headers,
            cookies=auth_cookies or None,
            verify=True,
        )

    async def __aenter__(self) -> "ScopedClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self._client.aclose()

    async def request(self, method: str, url: str, *, follow: bool = True, **kw) -> httpx.Response:
        """Authorized, audited request. Raises ScopeError if url leaves scope."""
        hops = 0
        current = url
        while True:
            try:
                self.scope.check(current)
            except ScopeError as exc:
                self.audit.blocked(current, str(exc))
                raise
            await self.limiter.wait()
            try:
                resp = await self._client.request(method, current, **kw)
            except httpx.HTTPError as exc:
                self.audit.request(method, current, None, error=type(exc).__name__)
                raise
            self.audit.request(method, current, resp.status_code)
            if follow and resp.is_redirect and hops < self.max_redirects:
                location = resp.headers.get("location")
                if not location:
                    return resp
                current = str(httpx.URL(current).join(location))
                hops += 1
                continue
            return resp

    async def get(self, url: str, **kw) -> httpx.Response:
        return await self.request("GET", url, **kw)
