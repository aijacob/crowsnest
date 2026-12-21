from __future__ import annotations

import httpx

from ..findings import Finding
from .base import Check

# header -> (human title, severity, remediation)
_EXPECTED = {
    "strict-transport-security": (
        "Missing HSTS header",
        "medium",
        "Send Strict-Transport-Security with a max-age of at least 15552000 and includeSubDomains.",
    ),
    "content-security-policy": (
        "Missing Content-Security-Policy",
        "medium",
        "Define a Content-Security-Policy that restricts script and object sources.",
    ),
    "x-content-type-options": (
        "Missing X-Content-Type-Options",
        "low",
        "Send X-Content-Type-Options: nosniff.",
    ),
    "referrer-policy": (
        "Missing Referrer-Policy",
        "low",
        "Send Referrer-Policy, e.g. strict-origin-when-cross-origin.",
    ),
}


class SecurityHeadersCheck(Check):
    id = "security-headers"
    title = "Response security headers"
    mode = "passive"

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = response.headers
        for name, (title, severity, remediation) in _EXPECTED.items():
            if name not in headers:
                findings.append(
                    Finding(
                        check_id=self.id,
                        title=title,
                        severity=severity,
                        url=url,
                        evidence=f"Response from {url} (HTTP {response.status_code}) "
                        f"did not include a {name} header.",
                        remediation=remediation,
                        key=name,
                    )
                )
        # X-Frame-Options OR CSP frame-ancestors is acceptable clickjacking defense.
        csp = headers.get("content-security-policy", "").lower()
        if "x-frame-options" not in headers and "frame-ancestors" not in csp:
            findings.append(
                Finding(
                    check_id=self.id,
                    title="No clickjacking protection",
                    severity="low",
                    url=url,
                    evidence=f"Response from {url} had neither an X-Frame-Options header "
                    f"nor a frame-ancestors directive in its CSP.",
                    remediation="Set X-Frame-Options: DENY or a CSP frame-ancestors directive.",
                    key="clickjacking",
                )
            )
        # A CSP whose connect-src allows any WebSocket or any host lets injected script
        # send data anywhere; name your own origin instead.
        if csp:
            directives = {}
            for part in csp.split(";"):
                bits = part.split()
                if bits:
                    directives[bits[0]] = bits[1:]
            sources = directives.get("connect-src", directives.get("default-src"))
            loose = [s for s in (sources or []) if s in ("*", "ws:", "wss:", "http:", "https:")]
            if loose:
                which = "connect-src" if "connect-src" in directives else "default-src"
                findings.append(
                    Finding(
                        check_id=self.id,
                        title="CSP lets scripts connect to any host",
                        severity="low",
                        url=url,
                        evidence=f"The {which} directive allows {' '.join(loose)}, so an injected "
                        "script could open a connection to any server.",
                        remediation="List only the origins the page talks to in connect-src; "
                        "'self' covers same-origin WebSockets in current browsers.",
                        confidence="tentative",
                        key="csp-connect-any",
                    )
                )
        return findings
