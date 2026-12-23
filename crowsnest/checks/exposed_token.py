"""Bot tokens visible in responses.

Lesson from a real support desk review: Telegram puts the bot token in the
request path, and HTTP client errors print the full URL, so the token leaked
into error messages shown to staff. Whoever holds it controls the bot. This
check looks for Telegram bot tokens in pages and scripts the engine already
fetched, and shows only a masked form as evidence.
"""

from __future__ import annotations

import re

import httpx

from ..findings import Finding
from .base import Check

# Either standalone or right after "bot" in an api.telegram.org URL.
_TELEGRAM = re.compile(r"(?:(?<=bot)|(?<![\w:]))(\d{6,12}):(AA[0-9A-Za-z_-]{32,34})(?![\w-])")
_TEXTUAL = ("text/", "application/javascript", "application/json", "application/xml", "application/x-javascript")


def _mask(bot_id: str, secret: str) -> str:
    return f"{bot_id}:{secret[:4]}…{secret[-2:]}"


class ExposedTokenCheck(Check):
    id = "exposed-token"
    title = "Telegram bot token exposed in a response"
    mode = "passive"
    per_page = True

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        ctype = response.headers.get("content-type", "").lower()
        if not any(ctype.startswith(t) for t in _TEXTUAL):
            return []
        try:
            body = response.text[:2_000_000]
        except Exception:
            return []
        seen: set[str] = set()
        findings: list[Finding] = []
        for m in _TELEGRAM.finditer(body):
            masked = _mask(m.group(1), m.group(2))
            if masked in seen:
                continue
            seen.add(masked)
            findings.append(
                Finding(
                    check_id=self.id,
                    title=self.title,
                    severity="high",
                    url=url,
                    evidence=f"The response body contains a Telegram bot token ({masked}, masked).",
                    remediation=("Revoke the token with @BotFather and issue a new one. Keep tokens "
                                 "server-side, and strip request URLs from errors before logging or "
                                 "showing them (Go: unwrap *url.Error)."),
                    key=f"telegram:{m.group(1)}",
                )
            )
        return findings
