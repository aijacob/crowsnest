from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from .base import Check

# A benign, obviously-foreign origin used only to observe reflection behavior.
_PROBE_ORIGIN = "https://crowsnest-cors-probe.example"


def _origins(host: str) -> list[tuple[str, str]]:
    """(Origin to send, what it means when the server trusts it). Each stands for a common mistake in
    a hand-written allowlist: no check at all, "null", matching the start, matching the end."""
    return [
        (_PROBE_ORIGIN, "any site"),
        ("null", "sandboxed frames and local files, which any site can create"),
        (f"https://{host}.crowsnest-cors-probe.example", f"any name that starts with {host}"),
        (f"https://crowsnestprobe{host}", f"any name that ends with {host}, such as evil{host}"),
    ]


class CorsReflectionCheck(Check):
    """Detects an over-permissive CORS policy by observing whether the server trusts
    origins it should not, with credentials allowed. This is a read-only observation,
    not an attack: it sends up to four GETs with an Origin header and reads the
    response headers. It stops at the first one that is trusted."""

    id = "cors-reflection"
    title = "CORS reflection with credentials"
    mode = "active"

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        for number, (origin, who) in enumerate(_origins(urlsplit(url).hostname or "")):
            try:
                resp = await client.get(url, headers={"Origin": origin})
            except httpx.HTTPError:
                if number == 0:
                    raise
                return []
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "").lower()
            if acac != "true":
                continue
            if acao == origin:
                return [Finding(
                    check_id=self.id,
                    title="CORS reflects arbitrary origin with credentials" if number == 0
                    else "CORS trusts origins it should not, with credentials",
                    severity="high", url=url,
                    evidence=f"Sending Origin: {origin} returned Access-Control-Allow-Origin: {acao} and "
                    f"Access-Control-Allow-Credentials: true. That trusts {who}.",
                    remediation="Compare the whole Origin with an explicit list of trusted origins, never a "
                    "part of it, and never allow null.",
                    key="reflect-creds")]
            if number == 0 and acao == "*":
                return [Finding(
                    check_id=self.id, title="CORS wildcard with credentials", severity="medium", url=url,
                    evidence="Response set Access-Control-Allow-Origin: * together with "
                    "Access-Control-Allow-Credentials: true (browsers reject this combo, "
                    "but it signals a misconfigured policy).",
                    remediation="Do not combine a wildcard origin with credentialed CORS.",
                    key="wildcard-creds")]
        return []
