from __future__ import annotations

import asyncio
import socket
import urllib.request
from urllib.parse import urljoin, urlsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from . import _htmlutil as H
from .base import Check

# Hosts that served malware in the 2024 polyfill.io campaign, as listed by Sansec. Some were ordinary
# CDNs before they changed hands, so old pages still point at them.
HOSTILE = ("polyfill.io", "bootcdn.net", "bootcss.com", "staticfile.net", "staticfile.org", "unionadjs.com",
           "xhsbpza.com", "union.macoms.la", "newcrbpc.com", "googie-anaiytics.com", "kuurza.com",
           "cdnboostcache.com", "data-1283.com", "data-1028.com")
MAX_HOSTS = 40


def hostile(host: str) -> str | None:
    host = host.lower().rstrip(".")
    return next((h for h in HOSTILE if host == h or host.endswith("." + h)), None)


def outside_hosts(page_url: str, html: str) -> dict[str, str]:
    """Hosts other than the page's own that its scripts come from, each with one address."""
    own = urlsplit(page_url).hostname or ""
    out: dict[str, str] = {}
    for src in H.script_sources(html):
        try:
            full = urljoin(page_url, src)
            parts = urlsplit(full)
            host = (parts.hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and host and host != own and "." in host:
            out.setdefault(host, full)
    return dict(list(out.items())[:MAX_HOSTS])


class ThirdPartyScriptCheck(Check):
    """Looks at where a page's scripts come from. A script runs with the full rights of
    the page, so a host that turned hostile, or a name nobody owns any more, controls
    the site. Only DNS is asked about other hosts; none of them is contacted."""

    id = "third-party-script"
    title = "Script from a host you should not trust"
    mode = "active"

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        page = await client.get(url)
        if not H.is_html(page):
            return []
        findings = []
        for host, src in outside_hosts(str(page.request.url), H.body_text(page)).items():
            bad = hostile(host)
            if bad:
                findings.append(Finding(
                    check_id=self.id, title=f"Page loads a script from {bad}, which served malware",
                    severity="critical", url=url, evidence=f"The page loads {src[:200]}.",
                    remediation="Remove the script now. If you still need the library, host a copy yourself or "
                                "use cdnjs with an integrity attribute, and check the page for other changes.",
                    key=f"hostile:{bad}"))
            elif await self._gone(client, host):
                findings.append(Finding(
                    check_id=self.id, title="Page loads a script from a name that does not exist",
                    severity="high", url=url,
                    evidence=f"The page loads {src[:200]}, and DNS says {host} does not exist.",
                    remediation="Remove the script tag. Whoever registers or claims that name can run code on "
                                "your page.",
                    confidence="tentative", key=f"gone:{host}"))
        return findings

    @staticmethod
    async def _gone(client: ScopedClient, host: str) -> bool:
        """True only when DNS answers, twice, that the name does not exist. With a proxy the names are
        resolved elsewhere, so nothing can be said."""
        if {"http", "https", "all"} & set(urllib.request.getproxies()) and client.scope.resolver is socket.getaddrinfo:
            return False
        for _ in range(2):
            try:
                await asyncio.to_thread(client.scope.resolver, host, None)
                return False
            except socket.gaierror as exc:
                if exc.errno != socket.EAI_NONAME:
                    return False
            except (OSError, UnicodeError):
                return False
        return True
