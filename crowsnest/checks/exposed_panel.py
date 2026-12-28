from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from ..scope import ScopeError
from .base import Check


@dataclass(frozen=True)
class _Panel:
    path: str
    proof: re.Pattern  # matched against the body, so a generic 404 page never counts
    title: str
    severity: str
    fix: str


def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern.encode(), re.IGNORECASE)


_VPN = "Restrict it to a VPN or an IP allowlist, and require authentication."

_AI = ("Bind it to localhost or a private network, and put a login in front of it. Otherwise anyone can run "
       "models at your cost, read what is loaded, and reach any flaw in it.")
_DATA = ("Turn on API keys and allow only your own servers to connect. An open vector database gives away the "
         "documents behind your AI features, and lets others change its answers.")

# Management and data interfaces whose mere public reachability is a recognised risk.
# Each is confirmed by a signature in the body, never by status code alone.
PANELS: tuple[_Panel, ...] = (
    _Panel("/_cluster/health", _rx(r'"cluster_name"\s*:'), "Elasticsearch is open to the internet",
           "high", "Bind Elasticsearch to localhost or an internal network and require authentication. "
           "An open instance exposes every indexed document."),
    _Panel("/solr/", _rx(r"Solr Admin|<title>\s*Solr"), "Apache Solr admin is reachable", "high", _VPN),
    _Panel("/adminer.php", _rx(r"Adminer"),
           "Adminer database tool is reachable", "medium",
           "Remove Adminer from production. It connects to any database given credentials, so exposing "
           "it is risky even behind its own login."),
    _Panel("/phpmyadmin/", _rx(r"phpMyAdmin|pma_username"), "phpMyAdmin is reachable", "low", _VPN),
    _Panel("/actuator", _rx(r'"_links"\s*:\s*\{[^}]*(health|env|self)'),
           "Spring Boot actuator is public", "medium",
           "Expose only the health endpoint, and require authentication for the rest of /actuator."),
    _Panel("/server-info", _rx(r"<title>\s*Apache Server Information"),
           "Apache server-info page is public", "medium",
           "Turn off mod_info, or restrict /server-info to local addresses."),
    _Panel("/wp-json/wp/v2/users", _rx(r'"slug"\s*:\s*"'), "WordPress user names are public", "low",
           "Block the users REST route, so attackers cannot list valid account names to target."),
    # Self-hosted AI services. Most ship with no login at all.
    _Panel("/api/tags", _rx(r'\A\s*\{\s*"models"\s*:\s*\[[^\]]*"(?:digest|modified_at)"\s*:'),
           "Ollama model server is open to the internet", "high", _AI),
    _Panel("/v1/models", _rx(r'"object"\s*:\s*"list"[\s\S]{0,4000}"owned_by"\s*:\s*"(?:vllm|llamacpp|library|sglang|'
                             r'organization_owner|localai)"'),
           "AI model server answers without a key", "high", _AI),
    _Panel("/collections", _rx(r'"result"\s*:\s*\{\s*"collections"\s*:\s*\['),
           "Qdrant vector database is open to the internet", "high", _DATA),
    _Panel("/api/v2/heartbeat", _rx(r'"nanosecond heartbeat"\s*:'),
           "Chroma vector database is open to the internet", "high", _DATA),
    _Panel("/v1/meta", _rx(r'"modules"\s*:[\s\S]*"version"\s*:|"hostname"\s*:[\s\S]*"modules"\s*:'),
           "Weaviate vector database is open to the internet", "medium", _DATA),
    _Panel("/api/kernels", _rx(r'\A\s*\[\s*\{[^\]]*"execution_state"\s*:'),
           "Jupyter server is open to the internet", "critical",
           "Take it off the internet now. Anyone who reaches it can run code on the machine. Turn on token "
           "login and put it behind a VPN."),
    _Panel("/system_stats", _rx(r'"comfyui_version"\s*:|"embedded_python"\s*:'),
           "ComfyUI is open to the internet", "high", _AI),
)


class ExposedPanelCheck(Check):
    """Looks for management and database interfaces that answer to the public internet,
    one GET per path. It only ever reads: it never submits a login or any credential,
    and it confirms each hit from a signature in the page body."""

    id = "exposed-panel"
    title = "Management interface reachable from the internet"
    mode = "active"

    def __init__(self) -> None:
        self._done: set[str] = set()

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin in self._done:
            return []
        self._done.add(origin)
        findings: list[Finding] = []
        failures = 0
        for panel in PANELS:
            target = origin + panel.path
            try:
                resp = await client.get(target, follow=False, max_body=65_536)
            except (httpx.HTTPError, ScopeError):
                failures += 1
                if failures >= 3:
                    raise
                continue
            if resp.status_code != 200 or not panel.proof.search(resp.content):
                continue
            findings.append(Finding(
                check_id=self.id, title=panel.title, severity=panel.severity, url=target,
                evidence=f"GET {target} returned HTTP 200 with content that identifies it.",
                remediation=panel.fix, confidence="tentative", key=panel.path))
        return findings
