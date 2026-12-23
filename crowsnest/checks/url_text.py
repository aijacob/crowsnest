"""Pages that display text taken from their own URL.

Lesson from a real support desk review: the sign-in page showed whatever was
in ``?sso_error=``, so a link to the genuine login page could say "Your account
is locked, call +1-555-0100". This check only changes message-like parameters
that are already in the URL it was given, to a harmless marker, and reports
whether the marker comes back in the page. It sends nothing else.
"""

from __future__ import annotations

import secrets
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from .base import Check

_MESSAGE_PARAMS = {
    "error", "err", "error_message", "errormessage", "error_description", "sso_error",
    "message", "msg", "notice", "alert", "info", "warning", "reason", "status_message", "flash",
}


class UrlTextReflectionCheck(Check):
    id = "url-text-reflection"
    title = "Page displays text taken from its URL"
    mode = "active"
    per_page = True

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        parts = urlsplit(url)
        params = parse_qs(parts.query, keep_blank_values=True)
        findings: list[Finding] = []
        for param in [p for p in params if p.lower() in _MESSAGE_PARAMS]:
            marker = f"crowsnest-text-probe-{secrets.token_hex(4)}"
            test_params = {k: v[:] for k, v in params.items()}
            test_params[param] = [marker]
            test_url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                   urlencode(test_params, doseq=True), ""))
            try:
                resp = await client.get(test_url, follow=True)
            except httpx.HTTPError:
                continue
            if "html" not in resp.headers.get("content-type", "").lower():
                continue
            if marker in resp.text:
                findings.append(
                    Finding(
                        check_id=self.id,
                        title=self.title,
                        severity="low",
                        url=url,
                        evidence=(f"Setting parameter {param!r} to the marker {marker!r} made the "
                                  f"marker appear in the HTML of the response (HTTP {resp.status_code}). "
                                  "Anyone can send a link that puts their own words on this page."),
                        remediation=("Pass a short code (?error=expired) and map it to fixed text, or "
                                     "keep the message in a short-lived cookie only the server sets. "
                                     "Never show an identity provider's error_description as is."),
                        key=f"param:{param}",
                    )
                )
        return findings
