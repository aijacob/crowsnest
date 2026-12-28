from __future__ import annotations

import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from .base import Check

# Names that carry a login. Losing one of these is losing the account.
_LOGIN = re.compile(r"sess|\bsid\b|(?:^|[._-])sid(?:$|[._-])|auth|token|jwt|login|remember|passport|identity",
                    re.IGNORECASE)
# Cookies that a page's own script has to read, or that hold nothing private: anti-CSRF tokens,
# analytics, consent and display choices. HttpOnly would break them or protect nothing.
_READABLE = re.compile(
    r"csrf|xsrf|^_g(?:a|id|at|cl)|^_fb[pc]$|^_hj|^_clck|^_clsk|^_pk_|^ajs_|^amplitude|^mp_|^optimizely|^intercom-|"
    r"^hubspotutk$|^__hs|consent|cookie[_-]?(?:policy|notice|banner)|^(?:lang|locale|language|theme|currency|"
    r"country|timezone|tz)$|_(?:lang|locale|theme|currency)$", re.IGNORECASE)


def _parse(set_cookie: str) -> tuple[str, dict[str, str]]:
    """Name and attributes. Read attribute by attribute: a cookie called `__Secure-id`, or a value that
    happens to contain "httponly", must not count as having the flag."""
    pair, *rest = set_cookie.split(";")
    attributes = {}
    for part in rest:
        key, _, value = part.partition("=")
        attributes[key.strip().lower()] = value.strip().strip('"')
    return pair.partition("=")[0].strip(), attributes


def _deletes(attributes: dict[str, str]) -> bool:
    """A Set-Cookie that removes a cookie leaves nothing to protect."""
    age = attributes.get("max-age", "")
    if age:
        return re.fullmatch(r"0+|-\d+", age) is not None
    try:
        when = parsedate_to_datetime(attributes["expires"].replace("-", " "))
    except (KeyError, ValueError, TypeError, IndexError):
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when < datetime.now(timezone.utc)


class CookieSecurityCheck(Check):
    id = "cookie-security"
    title = "Set-Cookie attributes"
    mode = "passive"

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        findings: list[Finding] = []
        for raw in response.headers.get_list("set-cookie"):
            name, attributes = _parse(raw)
            if not name or _deletes(attributes):
                continue
            login = bool(_LOGIN.search(name)) and not _READABLE.search(name)
            same_site = attributes.get("samesite", "").lower()
            missing = []
            if "secure" not in attributes:
                missing.append("Secure")
            if "httponly" not in attributes and not _READABLE.search(name):
                missing.append("HttpOnly")
            if not same_site:
                missing.append("SameSite")
            if missing:
                serious = "Secure" in missing or "HttpOnly" in missing
                findings.append(Finding(
                    check_id=self.id, title=f"Cookie '{name}' missing {', '.join(missing)}",
                    severity="medium" if serious and login else "low", url=url,
                    evidence=f"Set-Cookie for '{name}' observed without: {', '.join(missing)}.",
                    remediation="Set the Secure, HttpOnly, and SameSite attributes on session cookies.",
                    key=name))
            broken = self._refused(name, attributes, same_site, urlsplit(url).scheme)
            if broken:
                findings.append(Finding(
                    check_id=self.id, title=f"Browsers refuse the cookie '{name}'", severity="low", url=url,
                    evidence=f"Set-Cookie for '{name}' {broken}, so browsers drop it.",
                    remediation="Add the missing attribute, or rename the cookie.", key=f"{name}:refused"))
        return findings

    @staticmethod
    def _refused(name: str, attributes: dict[str, str], same_site: str, scheme: str) -> str:
        secure = "secure" in attributes
        if name.startswith("__Host-") and not (secure and attributes.get("path") == "/" and "domain" not in attributes):
            return "starts with __Host- but lacks Secure, has no Path=/ or names a Domain"
        if name.startswith("__Secure-") and not secure:
            return "starts with __Secure- but lacks Secure"
        if same_site == "none" and not secure and scheme == "https":
            return "says SameSite=None without Secure"
        return ""
