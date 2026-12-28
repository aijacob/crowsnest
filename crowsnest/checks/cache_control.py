from __future__ import annotations

import re

import httpx

from ..findings import Finding
from .base import Check
from .cookies import _parse as split_cookie

# Cookies that recognise a person. A language or theme cookie in a shared cache harms nobody.
_LOGIN = re.compile(r"sess|auth|token|jwt|\bsid\b|login|user|account|remember", re.IGNORECASE)
_SHARED = re.compile(r"\bpublic\b|\bs-maxage\s*=\s*[1-9]")


def _served_from_cache(headers: httpx.Headers) -> str:
    """How a CDN says that this reply came out of its cache, or an empty string."""
    for name in ("cf-cache-status", "x-cache", "x-vercel-cache", "x-nextjs-cache", "cdn-cache"):
        if re.search(r"\bhit\b", headers.get(name, ""), re.IGNORECASE):
            return f"{name}: {headers[name][:60]}"
    return ""


class CacheControlCheck(Check):
    """Flags responses that a shared cache may hand to the next visitor: a reply with a cookie, a
    login cookie that a CDN already serves from its cache, and a signed-in page marked as public."""

    id = "cache-control"
    title = "Sensitive response may be cacheable"
    mode = "passive"
    per_page = True

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        cc = response.headers.get("cache-control", "").lower()
        cookies = [split_cookie(raw)[0] for raw in response.headers.get_list("set-cookie")]
        login = [name for name in cookies if _LOGIN.search(name)]
        hit = _served_from_cache(response.headers)
        private = "no-store" in cc or "private" in cc
        if login and (hit or (_SHARED.search(cc) and not private)):
            where = f"the reply came from a shared cache ({hit})" if hit else f"Cache-Control is {cc!r}"
            return [Finding(
                check_id=self.id, title="A login cookie can be handed to the next visitor", severity="high", url=url,
                evidence=f"The reply sets the cookie {login[0]}, and {where}.",
                remediation="Send Cache-Control: private, no-store on every reply that sets a login cookie, tell the "
                "CDN not to cache replies with Set-Cookie, and purge its cache now.",
                confidence="firm" if hit else "tentative", key="login-cookie-shared")]
        request = response.request.headers if response._request is not None else httpx.Headers()
        if ("authorization" in request or "cookie" in request) and response.status_code == 200 \
                and "html" in response.headers.get("content-type", "") and _SHARED.search(cc) and not private:
            return [Finding(
                check_id=self.id, title="Signed-in page marked as public", severity="medium", url=url,
                evidence=f"This page was requested with a login and answered with Cache-Control: {cc}. A shared cache "
                "may keep it and show it to others.",
                remediation="Send Cache-Control: private, no-store on pages that depend on who is signed in.",
                confidence="tentative", key="signed-in-public")]
        if not cookies or "no-store" in cc or ("private" in cc and "no-cache" in cc):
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
