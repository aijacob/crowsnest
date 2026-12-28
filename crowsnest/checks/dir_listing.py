from __future__ import annotations

import re

import httpx

from ..findings import Finding
from . import _htmlutil as H
from .base import Check

# In the page title or its main heading, where a server puts it. The same words in the text of an
# article about web servers are not a listing.
_LISTING = re.compile(r"<(title|h1)[^<>]*>\s*(Index of /|Directory listing for)", re.IGNORECASE)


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
        match = _LISTING.search(body)
        if not match:
            return []
        hit = match.group(2)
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
