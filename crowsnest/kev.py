"""CISA's Known Exploited Vulnerabilities list: flaws that attackers are known to use.

A server can match hundreds of CVE numbers by version alone. This list says which ones to look at first.
"""

from __future__ import annotations

import json
import re

import httpx

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_ID = re.compile(r"CVE-\d{4}-\d{4,}\Z")
_MAX = 20_000_000


async def load(client: httpx.AsyncClient) -> frozenset[str] | None:
    """The CVE numbers on the list, or None when it could not be read."""
    try:
        resp = await client.get(URL, timeout=30)
        if resp.status_code != 200 or len(resp.content) > _MAX:
            return None
        rows = json.loads(resp.content)["vulnerabilities"]
        return frozenset(r["cveID"] for r in rows if _ID.match(str(r.get("cveID")))) or None
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        return None
