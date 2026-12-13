"""Small helpers for inspecting HTML bodies without a parser dependency."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx

_ATTR_URL_RE = re.compile(
    r"""(?P<attr>src|href|action)\s*=\s*["']?(?P<url>[^"'>\s]+)""", re.IGNORECASE
)
_SCRIPT_RE = re.compile(r"<script\b[^>]*>", re.IGNORECASE)
_LINK_RE = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
_INTEGRITY_RE = re.compile(r"\bintegrity\s*=", re.IGNORECASE)
_SRC_RE = re.compile(r"""\bsrc\s*=\s*["']?([^"'>\s]+)""", re.IGNORECASE)
_HREF_RE = re.compile(r"""\bhref\s*=\s*["']?([^"'>\s]+)""", re.IGNORECASE)


def is_html(response: httpx.Response) -> bool:
    return "text/html" in response.headers.get("content-type", "").lower()


def body_text(response: httpx.Response, limit: int = 2_000_000) -> str:
    try:
        return response.text[:limit]
    except Exception:  # pragma: no cover - decoding edge cases
        return ""


def same_host(page_url: str, resource_url: str) -> bool:
    p = urlsplit(page_url)
    r = urlsplit(resource_url)
    if not r.netloc:  # relative URL -> same host
        return True
    return r.netloc.lower() == p.netloc.lower()


def iter_attr_urls(html: str):
    for m in _ATTR_URL_RE.finditer(html):
        yield m.group("attr").lower(), m.group("url")


def iter_tags_with_src_or_href(html: str):
    """Yield (tag_text, resource_url, has_integrity) for script/link tags."""
    for rx in (_SCRIPT_RE, _LINK_RE):
        for m in rx.finditer(html):
            tag = m.group(0)
            url_m = _SRC_RE.search(tag) or _HREF_RE.search(tag)
            if not url_m:
                continue
            yield tag, url_m.group(1), bool(_INTEGRITY_RE.search(tag))
