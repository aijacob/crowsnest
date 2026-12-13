from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from .base import Check


class HttpsRedirectCheck(Check):
    """Confirms that the plaintext HTTP version of a page redirects to HTTPS.
    Sends one GET to the http:// origin and inspects the redirect target."""

    id = "https-redirect"
    title = "HTTP to HTTPS redirect"
    mode = "active"

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        parts = urlsplit(url)
        if parts.scheme != "https":
            return []
        http_url = urlunsplit(("http", parts.netloc, parts.path or "/", "", ""))
        try:
            resp = await client.get(http_url, follow=False)
        except httpx.HTTPError:
            return []  # plaintext port closed is fine, not a finding
        location = resp.headers.get("location", "")
        if resp.is_redirect and location.lower().startswith("https://"):
            return []
        return [
            Finding(
                check_id=self.id,
                title="HTTP not redirected to HTTPS",
                severity="medium",
                url=http_url,
                evidence=f"GET {http_url} returned HTTP {resp.status_code} "
                f"with Location: {location or '(none)'} instead of an https:// redirect.",
                remediation="Redirect all plaintext HTTP requests to HTTPS with a 301.",
                key="no-redirect",
            )
        ]
