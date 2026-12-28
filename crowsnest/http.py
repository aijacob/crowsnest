"""Scope-enforcing async HTTP client.

Thin wrapper over httpx that (1) checks scope before every request, including on
each hop of a redirect chain, (2) connects only to addresses that passed that
check, (3) logs to the audit trail, (4) rate-limits politely, and (5) stops reading
a response at a size cap. It sends an honest User-Agent and performs no TLS
fingerprint or header evasion. Redirects are followed manually so each hop is
re-authorized.
"""

from __future__ import annotations

import asyncio
import time
import urllib.request

import httpcore
import httpx

from . import __version__
from .audit import AuditLog
from .scope import Scope, ScopeError

USER_AGENT = f"crowsnest/{__version__} (+https://github.com/aijacob/crowsnest; authorized-testing-only)"
MAX_BODY = 5_000_000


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


class _VettedBackend(httpcore.AsyncNetworkBackend):
    """Resolve once, vet the addresses, connect to those. A name that answers with a
    public address for the scope check and 169.254.169.254 a moment later gets nowhere."""

    def __init__(self, scope: Scope):
        self._scope = scope
        self._inner = httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            ips = await asyncio.to_thread(self._scope.safe_ips, host)
        except ScopeError as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        error: Exception = httpcore.ConnectError(f"no address for {host}")
        for ip in list(dict.fromkeys(ips))[:4]:
            try:
                return await self._inner.connect_tcp(
                    ip, port, timeout=timeout, local_address=local_address,
                    socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                error = exc
        raise error

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise httpcore.ConnectError("unix sockets are not used")

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


def _vetted_transport(scope: Scope) -> httpx.AsyncBaseTransport | None:
    """None when a proxy is configured: the proxy resolves names then, not us."""
    if {"http", "https", "all"} & set(urllib.request.getproxies()):
        return None
    transport = httpx.AsyncHTTPTransport(verify=True)
    transport._pool._network_backend = _VettedBackend(scope)
    return transport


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
        max_body: int = MAX_BODY,
        transport: httpx.AsyncBaseTransport | None = None,
        rate_per_host: bool = False,
    ):
        """`rate_per_sec` covers all requests together, or each host with `rate_per_host`."""
        self.scope = scope
        self.audit = audit
        self._rate, self._per_host = rate_per_sec, rate_per_host
        self._limiters: dict[str, RateLimiter] = {}
        # True when requests carry a login, so "answers without one" cannot be judged.
        self.signed_in = bool(auth_headers or auth_cookies)
        self.max_redirects = max_redirects
        self.max_body = max_body
        headers = {"User-Agent": USER_AGENT}
        if auth_headers:
            headers.update(auth_headers)
        self._client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            headers=headers,
            cookies=auth_cookies or None,
            verify=True,
            transport=transport or _vetted_transport(scope),
        )

    async def __aenter__(self) -> "ScopedClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self._client.aclose()

    def _limiter(self, url: str) -> RateLimiter:
        host = (httpx.URL(url).host or "") if self._per_host else ""
        return self._limiters.setdefault(host, RateLimiter(self._rate))

    async def _send(self, method: str, url: str, max_body: int, **kw) -> httpx.Response:
        """One request, reading at most `max_body` decoded bytes of the reply."""
        async with self._client.stream(method, url, **kw) as resp:
            chunks, size = [], 0
            async for chunk in resp.aiter_bytes():
                chunks.append(chunk[: max_body - size])
                size += len(chunk)
                if size >= max_body:
                    break
            # The body is already decoded, so headers describing the wire form go.
            headers = [(k, v) for k, v in resp.headers.multi_items()
                       if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
            # A check that looks at delivery still needs to know how the page was packed.
            return httpx.Response(resp.status_code, headers=headers, content=b"".join(chunks), request=resp.request,
                                  extensions={"encoding": resp.headers.get("content-encoding", "").lower()})

    async def request(self, method: str, url: str, *, follow: bool = True,
                      max_body: int | None = None, **kw) -> httpx.Response:
        """Authorized, audited request. Raises ScopeError if url leaves scope."""
        hops = 0
        current = url
        while True:
            try:
                await asyncio.to_thread(self.scope.check, current)
            except ScopeError as exc:
                self.audit.blocked(current, str(exc))
                raise
            await self._limiter(current).wait()
            try:
                resp = await self._send(method, current, max_body or self.max_body, **kw)
            except httpx.HTTPError as exc:
                self.audit.request(method, current, None, error=type(exc).__name__)
                raise
            except httpx.InvalidURL as exc:
                raise httpx.UnsupportedProtocol(str(exc)) from exc
            self.audit.request(method, current, resp.status_code)
            if follow and resp.is_redirect and hops < self.max_redirects:
                location = resp.headers.get("location")
                if not location:
                    return resp
                try:
                    current = str(httpx.URL(current).join(location))
                except httpx.InvalidURL:
                    return resp
                hops += 1
                continue
            return resp

    async def get(self, url: str, **kw) -> httpx.Response:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw) -> httpx.Response:
        """A single POST, never redirect-followed. Used only for read-only probes such as
        a GraphQL introspection query or an MCP greeting."""
        kw.setdefault("follow", False)
        return await self.request("POST", url, **kw)
