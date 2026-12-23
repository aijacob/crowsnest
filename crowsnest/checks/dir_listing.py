from __future__ import annotations

import httpx

from ..findings import Finding
from . import _htmlutil as H
from .base import Check

_SIGNATURES = ("<title>Index of /", "Index of /", "Directory listing for")


class DirectoryListingCheck(Check):
    """Flags an auto-generated directory listing in the response body.
    Passive: only inspects the page the engine already fetched (no path guessing)."""

    id = "directory-listing"
    title = "Directory listing exposed"
    mode = "passive"
    per_page = True

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        if not H.is_html(response):
            return []
        body = H.body_text(response, limit=20000)
        hit = next((s for s in _SIGNATURES if s in body), None)
        if not hit:
            return []
        return [
            Finding(
                check_id=self.id,
                title=self.title,
                severity="medium",
                url=url,
                evidence=f"Response body contains an auto-index signature: {hit!r}.",
                remediation="Disable automatic directory indexing (e.g. Options -Indexes, "
                "autoindex off) and serve an explicit index file.",
                key="autoindex",
            )
        ]
