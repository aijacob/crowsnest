from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from . import _htmlutil as H
from .base import Check


class MixedContentCheck(Check):
    """On an HTTPS page, flags subresources loaded over plaintext http://."""

    id = "mixed-content"
    title = "Mixed content on HTTPS page"
    mode = "passive"
    per_page = True

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        if urlsplit(url).scheme != "https" or not H.is_html(response):
            return []
        html = H.body_text(response)
        insecure = []
        for attr, res_url in H.iter_attr_urls(html):
            if res_url.lower().startswith("http://"):
                insecure.append(f"{attr}={res_url}")
        if not insecure:
            return []
        sample = "; ".join(insecure[:5])
        more = "" if len(insecure) <= 5 else f" (+{len(insecure) - 5} more)"
        return [
            Finding(
                check_id=self.id,
                title=self.title,
                severity="medium",
                url=url,
                evidence=f"HTTPS page references {len(insecure)} plaintext resource(s): {sample}{more}.",
                remediation="Load all subresources over HTTPS; add an "
                "upgrade-insecure-requests CSP directive.",
                key="mixed",
            )
        ]
