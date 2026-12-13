from __future__ import annotations

from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from .base import Check

# Benign, obviously-external target. If the app redirects here, it redirects anywhere.
_PROBE = "https://crowsnest-redirect-probe.example/"
_REDIRECT_PARAMS = {
    "next", "url", "redirect", "redirect_uri", "redirect_url", "return",
    "return_url", "returnto", "dest", "destination", "continue", "goto", "r", "u",
}


class OpenRedirectCheck(Check):
    """Safe detection of open redirect. Only tampers with redirect-like parameters
    that already exist in the provided URL (no crawling or parameter guessing), and
    only observes whether the server bounces to an external origin."""

    id = "open-redirect"
    title = "Open redirect"
    mode = "active"

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        parts = urlsplit(url)
        params = parse_qs(parts.query, keep_blank_values=True)
        candidates = [p for p in params if p.lower() in _REDIRECT_PARAMS]
        findings: list[Finding] = []
        for param in candidates:
            test_params = {k: v[:] for k, v in params.items()}
            test_params[param] = [_PROBE]
            test_query = urlencode(test_params, doseq=True)
            test_url = urlunsplit(
                (parts.scheme, parts.netloc, parts.path, test_query, "")
            )
            try:
                resp = await client.get(test_url, follow=False)
            except httpx.HTTPError:
                continue
            location = resp.headers.get("location", "")
            if resp.is_redirect and location.startswith(_PROBE):
                findings.append(
                    Finding(
                        check_id=self.id,
                        title=self.title,
                        severity="high",
                        url=url,
                        evidence=f"Setting parameter {param!r} to {_PROBE} caused an "
                        f"HTTP {resp.status_code} redirect to Location: {location}.",
                        remediation="Validate redirect targets against an allowlist; never "
                        "redirect to a user-supplied absolute URL.",
                        key=f"param:{param}",
                    )
                )
        return findings
