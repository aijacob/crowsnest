"""Uploaded or user content served inline as a scriptable type.

Lesson from a real support desk review: the server decided between inline and
download by comparing the stored content type with ``image/svg+xml`` as an
exact string. An upload declared as ``image/svg+xml; charset=utf-8`` slipped
past and was served inline from the app's own origin, where an SVG can run
script. This check only reads responses the engine already fetched.
"""

from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from .base import Check

# Types a browser will execute script in when shown inline.
_ACTIVE = {"image/svg+xml", "text/html", "application/xhtml+xml", "text/xml", "application/xml"}
# Paths that usually hold content other people uploaded.
_USER_CONTENT = ("/files/", "/file/", "/uploads/", "/upload/", "/media/", "/attachments/",
                 "/attachment/", "/storage/", "/user-content/", "/usercontent/", "/avatars/", "/blobs/")


def _media_type(raw: str) -> str:
    return raw.split(";", 1)[0].strip().lower()


def _csp_blocks_script(csp: str) -> bool:
    """True when the CSP sandboxes the document or forbids all script."""
    directives = {}
    for part in csp.lower().split(";"):
        bits = part.split()
        if bits:
            directives[bits[0]] = bits[1:]
    if "sandbox" in directives and "allow-scripts" not in directives["sandbox"]:
        return True
    script = directives.get("script-src", directives.get("default-src"))
    return script is not None and script == ["'none'"]


class InlineActiveContentCheck(Check):
    id = "inline-active-content"
    title = "User content served inline as a scriptable type"
    mode = "passive"
    per_page = True

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        raw_type = response.headers.get("content-type", "")
        media = _media_type(raw_type)
        if media not in _ACTIVE:
            return []
        path = urlsplit(url).path.lower()
        user_content = any(seg in path for seg in _USER_CONTENT)
        # HTML pages are the site itself; only uploads matter. SVG is risky anywhere.
        if media != "image/svg+xml" and not user_content:
            return []
        # A folder index or a news page under /media/ is not an upload. A file name is.
        if response.status_code >= 400 or (media != "image/svg+xml" and "." not in path.rsplit("/", 1)[-1]):
            return []
        disposition = response.headers.get("content-disposition", "").lower()
        if disposition.startswith("attachment"):
            return []
        csp = response.headers.get("content-security-policy", "")
        if _csp_blocks_script(csp):
            return []
        note = ""
        if raw_type.strip().lower() != media or raw_type.strip() != raw_type.strip().lower():
            note = (" The type carries parameters or mixed case, as uploaded by the client; "
                    "a server that compares it as an exact string will not recognise it.")
        return [
            Finding(
                check_id=self.id,
                title=self.title,
                severity="medium" if user_content else "low",
                url=url,
                evidence=(f"Content-Type: {raw_type}; Content-Disposition: {disposition or '(none)'}; "
                          f"Content-Security-Policy: {csp or '(none)'}.{note}"),
                remediation=("Parse the content type (lower-case, without parameters) and serve "
                             "only an allowlist of safe types inline (png, jpeg, gif, webp, pdf, "
                             "audio, video). Send everything else as application/octet-stream with "
                             "Content-Disposition: attachment, and add "
                             "Content-Security-Policy: default-src 'none'; sandbox to file responses."),
                confidence="firm" if user_content else "tentative",
                key=media,
            )
        ]
