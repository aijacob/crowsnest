from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from ..scope import ScopeError
from . import _htmlutil as H
from .base import Check

# Standard locations. Each is a single GET; the signature is in the body.
_DOCS = (
    ("/swagger-ui/index.html", r"swagger-ui"),
    ("/swagger-ui.html", r"swagger-ui"),
    ("/swagger.json", r'"swagger"\s*:|"openapi"\s*:'),
    ("/openapi.json", r'"openapi"\s*:'),
    ("/v3/api-docs", r'"openapi"\s*:'),
    ("/api-docs", r'"swagger"\s*:|"openapi"\s*:'),
    ("/redoc", r"redoc"),
)
# Only well-known GraphQL mounts, so a POST never lands on some unrelated endpoint.
_GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql")
# A minimal, read-only introspection query. Nothing else is ever sent.
_INTROSPECTION = {"query": "query{__schema{queryType{name}}}"}
_DOC_RE = [(path, re.compile(sig, re.IGNORECASE)) for path, sig in _DOCS]


class ApiExposureCheck(Check):
    """Reports public API documentation and GraphQL introspection. The only GraphQL
    request sent is one standard introspection query, which asks the server to describe
    its own schema. No query, mutation or payload is sent against your data."""

    id = "api-exposure"
    title = "API surface exposed"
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

        for path, signature in _DOC_RE:
            try:
                resp = await client.get(origin + path, follow=False, max_body=200_000)
            except (httpx.HTTPError, ScopeError):
                failures += 1
                if failures >= 3:
                    return findings
                continue
            if resp.status_code == 200 and signature.search(H.body_text(resp, 200_000)):
                findings.append(Finding(
                    check_id=self.id, title="API documentation is public", severity="info",
                    url=origin + path,
                    evidence=f"GET {origin + path} returned an API specification or documentation UI.",
                    remediation="Confirm this is meant to be public. If not, require authentication for it.",
                    key="api-docs"))
                break

        finding = await self._graphql(client, origin)
        if finding:
            findings.append(finding)
        return findings

    async def _graphql(self, client: ScopedClient, origin: str) -> Finding | None:
        for path in _GRAPHQL_PATHS:
            target = origin + path
            try:
                resp = await client.post(target, json=_INTROSPECTION, max_body=200_000)
            except (httpx.HTTPError, ScopeError):
                continue
            ctype = resp.headers.get("content-type", "").lower()
            if resp.status_code != 200 or "json" not in ctype:
                continue
            try:
                doc = json.loads(resp.text)
            except ValueError:
                continue
            schema = (doc.get("data") or {}).get("__schema") if isinstance(doc, dict) else None
            if schema:
                return Finding(
                    check_id=self.id, title="GraphQL introspection is enabled", severity="low",
                    url=target,
                    evidence=f"A standard introspection query to {target} returned the schema, so anyone "
                             "can read your full API shape.",
                    remediation="Disable introspection in production (most GraphQL servers have a flag), "
                                "so the schema is not handed to everyone.",
                    confidence="firm", key="graphql-introspection")
        return None
