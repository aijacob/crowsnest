from __future__ import annotations

import json
from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from ..scope import ScopeError
from .base import Check

# Where MCP servers are usually mounted.
_PATHS = ("/mcp", "/api/mcp", "/mcp/")
# The greeting every MCP client sends first. It asks for a name and version and nothing else: no tool is
# listed, called or changed.
_HELLO = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "crowsnest", "version": "1"}},
}
_HEADERS = {"Accept": "application/json, text/event-stream"}


def _answer(resp: httpx.Response) -> dict | None:
    """The reply to the greeting, sent as plain JSON or as one server-sent event."""
    text = resp.text
    if "event-stream" in resp.headers.get("content-type", "").lower():
        text = next((line[5:].strip() for line in text.splitlines() if line.startswith("data:") and line[5:].strip()), "")
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    result = doc.get("result") if isinstance(doc, dict) else None
    return result if isinstance(result, dict) and "protocolVersion" in result else None


class ExposedMcpCheck(Check):
    """Finds Model Context Protocol servers that greet a stranger. One standard handshake per path, sent
    without a login. It never lists or calls a tool."""

    id = "exposed-mcp"
    title = "AI tool server (MCP) open to anyone"
    mode = "active"

    def __init__(self) -> None:
        self._done: set[str] = set()

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin in self._done or getattr(client, "signed_in", False):
            return []
        self._done.add(origin)
        for path in _PATHS:
            target = origin + path
            try:
                resp = await client.post(target, json=_HELLO, headers=_HEADERS, max_body=65_536)
            except (httpx.HTTPError, ScopeError):
                continue
            result = _answer(resp) if resp.status_code == 200 else None
            if result is None:
                continue
            info = result.get("serverInfo")
            info = info if isinstance(info, dict) else {}
            name = " ".join(str(info.get("name") or "unnamed").split())[:60]
            caps = result.get("capabilities")
            tools = " and says it offers tools" if isinstance(caps, dict) and "tools" in caps else ""
            return [Finding(
                check_id=self.id, title=self.title, severity="medium", url=target,
                evidence=f"{target} answered the MCP greeting without a login, as \"{name}\"{tools}.",
                remediation="If it is meant for the public, make sure no tool changes data or reads private "
                            "records. If not, require OAuth or a token, or bind it to a private network.",
                confidence="firm", key="mcp")]
        return []
