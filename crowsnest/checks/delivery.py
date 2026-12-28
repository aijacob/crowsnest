from __future__ import annotations

import asyncio
import re
import socket
import ssl
from urllib.parse import urljoin, urlsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from ..scope import ScopeError
from . import _htmlutil as H
from .base import Check

# Build tools put a hash in the name, so the content under one address never changes.
_HASHED = re.compile(r"[-._/](?=[\w-]*\d)[A-Za-z0-9_-]{8,}\.(?:js|mjs|css|woff2)$")
_ASSET = re.compile(r"""<(?:script[^>]+src|link[^>]+href)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_BIG = 20_000


def _alpn(host: str, port: int, address: str) -> str | None:
    """The protocol the server picks when a browser offers both. None when no connection was made."""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # nothing is sent; tls-config judges the certificate
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    try:
        with socket.create_connection((address, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                return ss.selected_alpn_protocol() or "http/1.1"
    except (ssl.SSLError, OSError):
        return None


def max_age(value: str) -> int:
    m = re.search(r"max-age\s*=\s*(\d+)", value.lower())
    return int(m.group(1)) if m else 0


class DeliveryCheck(Check):
    """How the site reaches the browser: HTTP/2 or 3, compression, and whether files that never
    change are kept. Not security holes, so all of it is informational. One page, one file and one
    handshake; no load is put on the site."""

    id = "delivery"
    title = "Speed and cost of delivery"
    mode = "active"

    def __init__(self) -> None:
        self._done: set[str] = set()

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin in self._done:
            return []
        self._done.add(origin)
        page = await client.get(url)
        if page.status_code != 200 or "html" not in page.headers.get("content-type", ""):
            return []
        findings: list[Finding] = []

        def note(title: str, target: str, evidence: str, fix: str, key: str) -> None:
            findings.append(Finding(check_id=self.id, title=title, severity="info", url=target, evidence=evidence,
                                    remediation=fix, key=key))

        packed = page.extensions.get("encoding")
        if packed == "" and len(page.content) > _BIG:
            note("Pages are sent uncompressed", url,
                 f"The page is {len(page.content) // 1000} KB and came without Content-Encoding, although gzip was offered.",
                 "Turn on gzip or Brotli for HTML, CSS, JavaScript and JSON. Text shrinks to about a quarter.",
                 "uncompressed")
        speaks_h3 = "h3" in page.headers.get("alt-svc", "")
        if parts.scheme == "https" and parts.hostname and not speaks_h3:
            port = parts.port or 443
            ips = await asyncio.to_thread(client.scope.safe_ips, parts.hostname)
            picked = await asyncio.to_thread(_alpn, parts.hostname, port, sorted(ips, key=lambda ip: ":" in ip)[0])
            if picked == "http/1.1":
                note("Site speaks only HTTP/1.1", origin,
                     "Offered HTTP/2 and HTTP/1.1 in the TLS handshake, the server chose HTTP/1.1.",
                     "Turn on HTTP/2 in the web server (nginx: `http2 on;`) or put a CDN in front. Pages with many files "
                     "load faster, most of all on phones.", "http1")
        asset = self._asset(page, url)
        if asset:
            try:
                file = await client.get(asset, max_body=1)
            except (httpx.HTTPError, ScopeError):
                return findings
            value = file.headers.get("cache-control", "")
            if file.status_code == 200 and max_age(value) < 86_400 and "immutable" not in value.lower():
                note("Files that never change are fetched again and again", asset,
                     f"The name holds a content hash, so this file never changes, but Cache-Control is {value or 'absent'}.",
                     "Send Cache-Control: public, max-age=31536000, immutable for files with a hash in the name. "
                     "Returning visitors then load nothing twice.", "static-not-cached")
        return findings

    @staticmethod
    def _asset(page: httpx.Response, url: str) -> str | None:
        """The first script or stylesheet of this same site with a content hash in its name."""
        host = urlsplit(url).netloc
        for ref in _ASSET.findall(H.body_text(page, 400_000)):
            target = urljoin(url, ref)
            if urlsplit(target).netloc == host and _HASHED.search(urlsplit(target).path):
                return target
        return None
