"""Check base class.

A check is `passive` (analyzes a response already fetched by the engine) or
`active` (makes its own authorized requests through the ScopedClient). Active
checks only ever send benign, read-only probes.
"""

from __future__ import annotations

import httpx

from ..findings import Finding
from ..http import ScopedClient


class Check:
    id: str = ""
    title: str = ""
    mode: str = "passive"  # "passive" | "active"

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        """Passive checks override this."""
        return []

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        """Active checks override this."""
        return []
