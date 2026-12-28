from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from . import _htmlutil as H
from .base import Check


# These answer differently for each browser, so a fixed hash would break the page.
_CHANGES_PER_VISITOR = {"fonts.googleapis.com", "use.typekit.net", "www.googletagmanager.com"}


class SubresourceIntegrityCheck(Check):
    """Flags cross-origin scripts/stylesheets loaded without a Subresource
    Integrity (integrity=) attribute."""

    id = "subresource-integrity"
    title = "Cross-origin resource without SRI"
    mode = "passive"
    per_page = True

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        if not H.is_html(response):
            return []
        html = H.body_text(response)
        offenders = []
        for tag, res_url, has_integrity in H.iter_tags_with_src_or_href(html):
            if has_integrity:
                continue
            if tag[:5].lower() == "<link" and not H.rel(tag) & {"stylesheet", "modulepreload"}:
                continue  # preconnect, canonical and icons run nothing
            if urlsplit(res_url).hostname in _CHANGES_PER_VISITOR:
                continue
            # only absolute, cross-origin, http(s) resources matter for SRI
            if res_url.startswith(("http://", "https://", "//")) and not H.same_host(url, res_url):
                offenders.append(res_url)
        if not offenders:
            return []
        sample = "; ".join(offenders[:5])
        more = "" if len(offenders) <= 5 else f" (+{len(offenders) - 5} more)"
        return [
            Finding(
                check_id=self.id,
                title=self.title,
                severity="low",
                url=url,
                evidence=f"{len(offenders)} cross-origin resource(s) lack an integrity "
                f"attribute: {sample}{more}.",
                remediation="Add integrity and crossorigin attributes to cross-origin "
                "script and stylesheet tags.",
                key="sri",
            )
        ]
