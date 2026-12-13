from __future__ import annotations

import re

import httpx

from ..findings import Finding
from .base import Check

# Headers that commonly leak software versions.
_BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
_VERSION_RE = re.compile(r"\d+\.\d+")


class InfoDisclosureCheck(Check):
    id = "info-disclosure"
    title = "Version banner disclosure"
    mode = "passive"

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        findings: list[Finding] = []
        for header in _BANNER_HEADERS:
            value = response.headers.get(header)
            if value and _VERSION_RE.search(value):
                findings.append(
                    Finding(
                        check_id=self.id,
                        title=f"Version disclosed in {header} header",
                        severity="low",
                        url=url,
                        evidence=f"{header}: {value}",
                        remediation=f"Suppress or genericize the {header} header so it does "
                        "not reveal exact software versions.",
                        confidence="firm",
                        key=header,
                    )
                )
        return findings
