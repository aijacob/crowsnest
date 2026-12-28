from __future__ import annotations

import re
from urllib.parse import urlsplit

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


SIX_MONTHS = 15_552_000


def _policy(value: str) -> dict[str, list[str]]:
    """CSP directives. The first copy of a directive is the one browsers use."""
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        words = part.split()
        if words:
            out.setdefault(words[0].lower(), words[1:])
    return out


def weak_script_rules(directives: dict[str, list[str]]) -> list[str]:
    """Why a policy would not stop an injected script, in words. Empty when it would."""
    sources = directives.get("script-src-elem", directives.get("script-src", directives.get("default-src")))
    if sources is None:
        return ["it has no script-src or default-src, so any script may run"]
    low = [s.lower() for s in sources]
    pinned = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in low)
    strict = "'strict-dynamic'" in low and pinned
    why = []
    # A nonce or hash switches 'unsafe-inline' off, and strict-dynamic switches host lists off.
    if "'unsafe-inline'" in low and not pinned:
        why.append("'unsafe-inline' lets scripts written into the page run")
    loose = [s for s in low if s in ("*", "http:", "https:", "data:", "blob:")]
    if loose and not strict:
        why.append(f"{' '.join(loose)} lets scripts load from anywhere")
    return why


class SecurityHeadersCheck(Check):
    id = "security-headers"
    title = "Response security headers"
    mode = "passive"

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        findings: list[Finding] = []
        headers = response.headers
        https = urlsplit(url).scheme == "https"
        trial = "content-security-policy-report-only" in headers
        for name, (title, severity, remediation) in _EXPECTED.items():
            if name == "strict-transport-security" and not https:
                continue  # browsers ignore it over plain HTTP; https-redirect covers that case
            if name not in headers:
                if name == "content-security-policy" and trial:
                    title, severity = "Content-Security-Policy only reports", "low"
                    remediation = ("Once the reports are quiet, send the same policy as Content-Security-Policy "
                                   "so it starts to block.")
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
        findings += self._weak_values(url, headers, https)
        if csp:
            directives = _policy(csp)
            why = weak_script_rules(directives)
            if why:
                findings.append(Finding(
                    check_id=self.id, title="Content-Security-Policy does not stop injected scripts",
                    severity="low", url=url, evidence=f"The policy is set, but {'; '.join(why)}.",
                    remediation="Give each inline script a nonce, drop 'unsafe-inline' and list the hosts you "
                                "load scripts from.",
                    key="csp-weak-script"))
            # A connect-src that allows any WebSocket or any host lets injected script send data
            # anywhere; name your own origin instead.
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

    def _weak_values(self, url: str, headers: httpx.Headers, https: bool) -> list[Finding]:
        """Headers that are sent with a value that does little."""
        out: list[Finding] = []

        def weak(title: str, evidence: str, fix: str, key: str, severity: str = "low") -> None:
            out.append(Finding(check_id=self.id, title=title, severity=severity, url=url, evidence=evidence,
                               remediation=fix, key=key))

        hsts = headers.get("strict-transport-security")
        if hsts is not None and https:
            age = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
            seconds = int(age.group(1)[:12]) if age else 0
            if seconds < SIX_MONTHS:
                weak("HSTS is switched off" if seconds == 0 else "HSTS is too short to help",
                     f"Strict-Transport-Security: {hsts[:120]}",
                     "Raise max-age to at least 15552000 (180 days).", "hsts-short", "medium" if seconds == 0 else "low")
        sniff = headers.get("x-content-type-options")
        if sniff is not None and "nosniff" not in sniff.lower():
            weak("X-Content-Type-Options has no effect", f"X-Content-Type-Options: {sniff[:80]}",
                 "The only value browsers know is nosniff.", "nosniff-value")
        referrer = headers.get("referrer-policy", "")
        last = referrer.lower().split(",")[-1].strip()
        if last == "unsafe-url":
            weak("Full addresses are sent to other sites", f"Referrer-Policy: {referrer[:120]}",
                 "Use strict-origin-when-cross-origin. With unsafe-url, tokens and searches in your addresses "
                 "reach every site you link to.", "referrer-value")
        return out
