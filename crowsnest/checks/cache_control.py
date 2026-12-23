from __future__ import annotations

import httpx

from ..findings import Finding
from .base import Check


class CacheControlCheck(Check):
    """Flags responses that set a cookie (likely session-bearing / sensitive) but
    do not instruct caches to keep the response private."""

    id = "cache-control"
    title = "Sensitive response may be cacheable"
    mode = "passive"
    per_page = True

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        if "set-cookie" not in response.headers:
            return []
        cc = response.headers.get("cache-control", "").lower()
        safe = ("no-store" in cc) or ("private" in cc and "no-cache" in cc)
        if safe:
            return []
        return [
            Finding(
                check_id=self.id,
                title=self.title,
                severity="low",
                url=url,
                evidence=f"Response set a cookie but Cache-Control was {cc or '(absent)'!r}, "
                "which does not prevent shared-cache storage.",
                remediation="Send Cache-Control: no-store (or private, no-cache) on responses "
                "that set cookies or contain user data.",
                key="cacheable",
            )
        ]
