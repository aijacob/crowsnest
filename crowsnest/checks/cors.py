from __future__ import annotations

from ..findings import Finding
from ..http import ScopedClient
from .base import Check

# A benign, obviously-foreign origin used only to observe reflection behavior.
_PROBE_ORIGIN = "https://crowsnest-cors-probe.example"


class CorsReflectionCheck(Check):
    """Detects an over-permissive CORS policy by observing whether the server
    reflects an arbitrary Origin back with credentials allowed. This is a
    read-only observation, not an attack: it sends one GET with an Origin header
    and inspects the response headers."""

    id = "cors-reflection"
    title = "CORS reflection with credentials"
    mode = "active"

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        resp = await client.get(url, headers={"Origin": _PROBE_ORIGIN})
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()
        findings: list[Finding] = []
        if acao == _PROBE_ORIGIN and acac == "true":
            findings.append(
                Finding(
                    check_id=self.id,
                    title="CORS reflects arbitrary origin with credentials",
                    severity="high",
                    url=url,
                    evidence=f"Sending Origin: {_PROBE_ORIGIN} returned "
                    f"Access-Control-Allow-Origin: {acao} and "
                    f"Access-Control-Allow-Credentials: true.",
                    remediation="Never reflect the Origin header while allowing credentials. "
                    "Use an explicit allowlist of trusted origins.",
                    key="reflect-creds",
                )
            )
        elif acao == "*" and acac == "true":
            findings.append(
                Finding(
                    check_id=self.id,
                    title="CORS wildcard with credentials",
                    severity="medium",
                    url=url,
                    evidence="Response set Access-Control-Allow-Origin: * together with "
                    "Access-Control-Allow-Credentials: true (browsers reject this combo, "
                    "but it signals a misconfigured policy).",
                    remediation="Do not combine a wildcard origin with credentialed CORS.",
                    key="wildcard-creds",
                )
            )
        return findings
