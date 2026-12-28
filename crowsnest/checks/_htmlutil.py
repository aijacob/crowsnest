"""Small helpers for inspecting HTML bodies without a parser dependency."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx

_ATTR_URL_RE = re.compile(
    r"""(?P<attr>src|href|action)\s*=\s*["']?(?P<url>[^"'>\s]+)""", re.IGNORECASE
)
# `[^<>]` and not `[^>]`: a page full of unclosed "<script" would otherwise take minutes to read.
_SCRIPT_RE = re.compile(r"<script\b[^<>]*>", re.IGNORECASE)
_LINK_RE = re.compile(r"<link\b[^<>]*>", re.IGNORECASE)
_TAG_RE = re.compile(r"<([a-z][a-z0-9-]*)\b([^<>]*)>", re.IGNORECASE)
_REL_RE = re.compile(r"""\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.IGNORECASE)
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


def rel(tag: str) -> set[str]:
    match = _REL_RE.search(tag)
    return set((match.group(1) or match.group(2) or match.group(3) or "").lower().split()) if match else set()


# <link> relations that make the browser load the target into this page.
LOADED_RELS = {"stylesheet", "preload", "modulepreload", "icon", "manifest", "apple-touch-icon"}


def iter_loaded(html: str):
    """Yield (attribute, url) for everything the page itself loads or submits to. A plain link to
    another site is not in here: following it is the visitor's choice."""
    for m in _TAG_RE.finditer(html):
        tag, attributes = m.group(1).lower(), m.group(2)
        if tag == "a" or tag == "base":
            continue
        for a in _ATTR_URL_RE.finditer(attributes):
            attr = a.group("attr").lower()
            if attr == "href" and not (tag == "link" and rel(attributes) & LOADED_RELS):
                continue
            yield attr, a.group("url")


def script_sources(html: str) -> list[str]:
    """Addresses of the scripts a page loads, in order, without repeats."""
    out = []
    for m in _SCRIPT_RE.finditer(html):
        src = _SRC_RE.search(m.group(0))
        if src:
            out.append(src.group(1).replace("&amp;", "&").replace("&#038;", "&"))
    return list(dict.fromkeys(out))
