from __future__ import annotations

import json
import re
from datetime import date, datetime, timezone
from pathlib import Path

import httpx

from ..findings import Finding
from .base import Check

# Written by tools/update_eol.py from endoflife.date.
_DATA = json.loads((Path(__file__).parent.parent / "data" / "eol.json").read_text(encoding="utf-8"))
_HEADERS = ("server", "x-powered-by")
_BANNER = re.compile(r"([A-Za-z][A-Za-z-]*)/(\d+(?:\.\d+){1,2})")


# These patch the copy they ship and keep its version number, so the number says little about them.
_DISTRIBUTION = re.compile(r"ubuntu|debian|\+deb|red ?hat|\.el\d|centos|rocky|alma ?linux|fedora|suse|amazon linux|alpine",
                           re.IGNORECASE)


def distribution(banner: str) -> bool:
    """True when the banner says a Linux distribution packaged the software."""
    return bool(_DISTRIBUTION.search(banner))


def lookup(product: str, version: str, today: date) -> tuple[str, str, date] | None:
    """(name, release line, last day of support) when that line is no longer supported."""
    entry = _DATA["products"].get(product.lower())
    if not entry:
        return None
    parts = version.split(".")
    for size in range(len(parts), 0, -1):
        line = ".".join(parts[:size])
        if line in entry["lines"]:
            ended = date.fromisoformat(entry["lines"][line])
            return (entry["name"], line, ended) if ended < today else None
    return None


class EndOfSupportCheck(Check):
    """Flags server software whose release line no longer gets security fixes, judged by
    the version the server announces."""

    id = "end-of-support"
    title = "Software that no longer gets security fixes"
    mode = "passive"

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        today = datetime.now(timezone.utc).date()
        findings = []
        for header in _HEADERS:
            value = response.headers.get(header, "")[:500]
            for product, version in _BANNER.findall(value):
                hit = lookup(product, version, today)
                if not hit:
                    continue
                name, line, ended = hit
                packaged = distribution(value)
                findings.append(Finding(
                    check_id=self.id, title=f"{name} {line} no longer gets security fixes" if not packaged
                    else f"{name} {line} depends on your Linux distribution for security fixes",
                    severity="info" if packaged else "medium", url=url,
                    evidence=f"{header}: {value[:120]}. The {name} project supported {line} until {ended.isoformat()}.",
                    remediation="Check that the distribution release itself still gets updates, and that they are "
                                "installed." if packaged else f"Move to a supported {name} release. If it comes from "
                                "your Linux distribution, check that the distribution itself still gets updates.",
                    confidence="tentative", key=f"{product.lower()}:{line}"))
        return findings
