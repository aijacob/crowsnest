from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from .base import Check


class SecurityTxtCheck(Check):
    """Checks for a security.txt (RFC 9116), which tells people who find a problem how
    to reach you."""

    id = "security-txt"
    title = "security.txt contact file"
    mode = "active"

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        parts = urlsplit(url)
        target = f"{parts.scheme}://{parts.netloc}/.well-known/security.txt"
        try:
            resp = await client.get(target, max_body=65_536)
        except httpx.HTTPError:
            return []
        text = resp.text if resp.status_code == 200 else ""
        if not re.search(r"^contact:", text, re.IGNORECASE | re.MULTILINE):
            return [Finding(
                check_id=self.id, title="No security contact published", severity="info", url=target,
                evidence=f"GET {target} returned HTTP {resp.status_code} without a Contact line.",
                remediation="Publish /.well-known/security.txt with Contact and Expires lines.",
                key="missing")]
        match = re.search(r"^expires:\s*(\S+)", text, re.IGNORECASE | re.MULTILINE)
        try:
            expires = datetime.fromisoformat(match.group(1).upper().replace("Z", "+00:00")) if match else None
        except ValueError:
            expires = None
        if expires and expires.tzinfo and expires < datetime.now(timezone.utc):
            return [Finding(
                check_id=self.id, title="security.txt has expired", severity="low", url=target,
                evidence=f"{target} says Expires: {match.group(1)}.",
                remediation="Confirm the contact still works and set a new Expires date.", key="expired")]
        return []
