"""Check base class.

A check is `passive` (analyzes a response already fetched by the engine) or
`active` (makes its own authorized requests through the ScopedClient). Active
checks only ever send benign, read-only probes.
"""

from __future__ import annotations

from typing import Callable

import httpx

from ..findings import Finding
from ..http import ScopedClient


class Check:
    id: str = ""
    title: str = ""
    mode: str = "passive"  # "passive" | "active"
    # True when the answer depends on the page rather than the whole site. Site-wide
    # checks run once per host, so a missing header is one finding, not one per page.
    per_page: bool = False
    # Set by the engine. A check that downloads something besides the page can pass it
    # on, called as observe(page_url, response), so hostnames inside it are noticed.
    observe: Callable[[str, httpx.Response], None] | None = None

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        """Passive checks override this."""
        return []

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        """Active checks override this."""
        return []
