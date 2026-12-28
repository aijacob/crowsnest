from __future__ import annotations

import base64
import hashlib
import json
import re
from urllib.parse import urljoin, urlsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from ..scope import ScopeError
from . import _htmlutil as H
from .base import Check

# (what it is, pattern, severity). Only formats with a distinctive prefix are listed:
# guessing at "anything random-looking" is where false alarms come from. Keys meant to
# be public (Stripe pk_, Google Maps, Firebase web config, Supabase anon) are left out.
_PATTERNS: tuple[tuple[str, re.Pattern, str], ...] = (
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
                               r"(?:\\n|\s)*([A-Za-z0-9+/=]{40,})"), "critical"),
    ("Stripe secret key", re.compile(r"\b([sr]k_live_[0-9A-Za-z]{20,})\b"), "critical"),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})\b"), "critical"),
    ("GitLab token", re.compile(r"\b(glpat-[0-9A-Za-z_-]{20,})"), "critical"),
    ("OpenAI key", re.compile(r"\b(sk-(?:proj|svcacct|admin)-[0-9A-Za-z_-]{40,})"), "critical"),
    ("Anthropic key", re.compile(r"\b(sk-ant-[0-9A-Za-z_-]{40,})"), "critical"),
    ("AWS access key ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), "high"),
    ("SendGrid key", re.compile(r"\b(SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43})\b"), "critical"),
    ("Slack token", re.compile(r"\b(xox[abprs]-[0-9A-Za-z-]{20,})"), "critical"),
    ("Slack webhook", re.compile(r"(hooks\.slack\.com/services/T[0-9A-Z]{6,}/B[0-9A-Z]{6,}/[0-9A-Za-z]{20,})"),
     "medium"),
    ("Discord webhook", re.compile(r"(discord(?:app)?\.com/api/webhooks/\d{16,20}/[0-9A-Za-z_-]{60,})"), "medium"),
    ("npm token", re.compile(r"\b(npm_[0-9A-Za-z]{36})\b"), "critical"),
    ("PyPI token", re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[0-9A-Za-z_-]{50,})"), "critical"),
    ("Supabase secret key", re.compile(r"\b(sb_secret_[0-9A-Za-z_-]{20,})"), "critical"),
    ("Google OAuth client secret", re.compile(r"\b(GOCSPX-[0-9A-Za-z_-]{28})"), "high"),
    ("Hugging Face token", re.compile(r"\b(hf_[A-Za-z]{34})\b"), "critical"),
    ("Groq key", re.compile(r"\b(gsk_[0-9A-Za-z]{52})\b"), "critical"),
    ("OpenRouter key", re.compile(r"\b(sk-or-v1-[0-9a-f]{64})\b"), "critical"),
    ("xAI key", re.compile(r"\b(xai-[0-9A-Za-z]{80})\b"), "critical"),
    ("Perplexity key", re.compile(r"\b(pplx-[0-9A-Za-z]{48})\b"), "critical"),
    ("Replicate token", re.compile(r"\b(r8_[0-9A-Za-z]{37})\b"), "critical"),
    ("DigitalOcean token", re.compile(r"\b(do[opr]_v1_[0-9a-f]{64})\b"), "critical"),
    ("Shopify access token", re.compile(r"\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b"), "critical"),
    ("Square access token", re.compile(r"\b(sq0csp-[0-9A-Za-z_-]{43}|EAAA[0-9A-Za-z_-]{60})\b"), "critical"),
    ("Mailchimp key", re.compile(r"\b([0-9a-f]{32}-us\d{1,2})\b"), "high"),
    ("Atlassian token", re.compile(r"\b(ATATT3[0-9A-Za-z_=-]{100,})"), "critical"),
    ("Airtable token", re.compile(r"\b(pat[0-9A-Za-z]{14}\.[0-9a-f]{64})\b"), "critical"),
    ("Notion token", re.compile(r"\b(ntn_[0-9A-Za-z]{40,})\b"), "critical"),
    ("Linear key", re.compile(r"\b(lin_api_[0-9A-Za-z]{40})\b"), "critical"),
    ("Postman key", re.compile(r"\b(PMAK-[0-9a-f]{24}-[0-9a-f]{34})\b"), "high"),
    ("Databricks token", re.compile(r"\b(dapi[0-9a-f]{32}(?:-\d)?)\b"), "critical"),
    ("Grafana token", re.compile(r"\b(glsa_[0-9A-Za-z]{32}_[0-9a-f]{8})\b"), "high"),
    ("Vault token", re.compile(r"\b(hvs\.[0-9A-Za-z_-]{90,})"), "critical"),
    ("Doppler token", re.compile(r"\b(dp\.(?:pt|st|sa|ct)\.[0-9A-Za-z._-]{40,})"), "critical"),
    ("Database address with its password", re.compile(
        r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://[^\s:@/\"'`<>$\{]{1,64}:[^\s:@/\"'`<>$\{]{8,128}"
        r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"), "critical"),
)
_JWT = re.compile(r"\beyJ[0-9A-Za-z_-]{10,}\.(eyJ[0-9A-Za-z_-]{10,})\.[0-9A-Za-z_-]{20,}")
_SCRIPT = re.compile(r"""<script\b[^<>]*\bsrc\s*=\s*["']?([^"'>\s]+)""", re.IGNORECASE)
_SOURCE_MAP = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"*]+)")
_PLACEHOLDER = re.compile(r"example|x{6,}|0{8,}|1234567|your[_-]?|:(?:password|passw0rd|changeme|secret|user_?pass)@", re.IGNORECASE)
MAX_SCRIPTS = 15


def _mask(secret: str) -> str:
    return f"{secret[:7]}...{secret[-3:]}" if len(secret) >= 16 else "..."


def scan_text(text: str) -> list[tuple[str, str, str]]:
    """(kind, secret, severity) for each distinct secret in `text`."""
    out: dict[str, tuple[str, str, str]] = {}
    for kind, pattern, severity in _PATTERNS:
        for match in pattern.finditer(text):
            secret = match.group(1)
            if not _PLACEHOLDER.search(secret) and len(set(secret)) >= 8:
                out.setdefault(secret, (kind, secret, severity))
    for match in _JWT.finditer(text):
        payload = match.group(1)
        try:
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(claims, dict) and claims.get("role") == "service_role":
            out.setdefault(match.group(0), ("Supabase service key", match.group(0), "critical"))
    return list(out.values())


class ExposedSecretCheck(Check):
    """Looks for live credentials in the page and the scripts it loads from hosts in
    scope, including public source maps. Secrets are never tested against the service
    they belong to, and evidence is masked."""

    id = "exposed-secret"
    title = "Credential visible in page source"
    mode = "active"

    def __init__(self) -> None:
        self._done: set[str] = set()

    async def _text(self, client: ScopedClient, url: str, page: str) -> str | None:
        if url in self._done or not client.scope.allows(url):
            return None
        self._done.add(url)
        try:
            resp = await client.get(url, max_body=3_000_000)
        except (httpx.HTTPError, ScopeError):
            return None
        if resp.status_code != 200 or H.is_html(resp):
            return None
        if self.observe:
            self.observe(page, resp)
        return resp.text

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        page = await client.get(url)
        html = H.body_text(page)
        base = str(page.request.url)
        places = [(base, html)]
        findings: list[Finding] = []
        scripts = list(dict.fromkeys(urljoin(base, s) for s in _SCRIPT.findall(html)))
        for script in scripts[:MAX_SCRIPTS]:
            text = await self._text(client, script, url)
            if not text:
                continue
            places.append((script, text))
            maps = _SOURCE_MAP.findall(text[-2000:])
            if not maps or maps[-1].startswith("data:"):
                continue
            map_url = urljoin(script, maps[-1])
            source = await self._text(client, map_url, url)
            if source and '"sourcesContent"' in source:
                places.append((map_url, source))
                findings.append(Finding(
                    check_id=self.id, title="Original source code is public", severity="low", url=url,
                    evidence=f"{map_url} is a source map that includes the original source files.",
                    remediation="Stop publishing source maps, or upload them only to your error tracker.",
                    key=f"map:{urlsplit(script).path.rsplit('/', 1)[0]}"))
        for place, text in places:
            for kind, secret, severity in scan_text(text):
                digest = hashlib.sha256(secret.encode()).hexdigest()[:12]
                findings.append(Finding(
                    check_id=self.id, title=f"{kind} visible to every visitor", severity=severity, url=url,
                    evidence=f"{place} contains {_mask(secret)} (masked).",
                    remediation="Revoke the key now, issue a new one, and call the service from your "
                                "server so the key never reaches the browser.",
                    key=f"{kind}:{digest}"))
        return findings
