from __future__ import annotations

import httpx

from ..findings import Finding
from .base import Check


def _cookie_name(set_cookie: str) -> str:
    return set_cookie.split("=", 1)[0].strip()


class CookieSecurityCheck(Check):
    id = "cookie-security"
    title = "Set-Cookie attributes"
    mode = "passive"

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        findings: list[Finding] = []
        # httpx exposes multiple Set-Cookie headers via get_list
        raw = response.headers.get_list("set-cookie") if hasattr(
            response.headers, "get_list"
        ) else response.headers.get_all("set-cookie")  # pragma: no cover
        for sc in raw:
            lowered = sc.lower()
            name = _cookie_name(sc)
            missing = []
            if "secure" not in lowered:
                missing.append("Secure")
            if "httponly" not in lowered:
                missing.append("HttpOnly")
            if "samesite" not in lowered:
                missing.append("SameSite")
            if missing:
                findings.append(
                    Finding(
                        check_id=self.id,
                        title=f"Cookie '{name}' missing {', '.join(missing)}",
                        severity="medium" if "Secure" in missing or "HttpOnly" in missing else "low",
                        url=url,
                        evidence=f"Set-Cookie for '{name}' observed without: {', '.join(missing)}.",
                        remediation="Set the Secure, HttpOnly, and SameSite attributes on session cookies.",
                        key=name,
                    )
                )
        return findings
