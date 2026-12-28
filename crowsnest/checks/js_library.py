from __future__ import annotations

import re

import httpx

from ..findings import Finding
from . import _htmlutil as H
from .base import Check

_V = r"(\d+\.\d+(?:\.\d+)?)"
_SRC = re.compile(r"""<script\b[^<>]*\bsrc\s*=\s*["']?([^"'>\s]+)""", re.IGNORECASE)


def _forms(name: str) -> re.Pattern:
    """`name-1.2.3.min.js`, `name@1.2.3/` and `/name/1.2.3/`. WordPress's `?ver=` is
    ignored here: plugins put their own version there, not the library's."""
    return re.compile(
        rf"(?:^|/){name}(?:[-.]{_V}(?:\.slim)?(?:\.min)?\.js|@{_V}(?:/|$)|/{_V}/)", re.IGNORECASE)


# The copy WordPress ships itself does carry the real version.
_WP_JQUERY = re.compile(rf"/wp-includes/js/jquery/jquery(?:\.min)?\.js\?ver={_V}", re.IGNORECASE)


# (library, pattern, [(from, fixed_in, advisory, severity)])
_LIBRARIES = (
    ("jQuery", _forms(r"jquery"), [("0", "3.5.0", "CVE-2020-11022", "medium")]),
    ("jQuery UI", _forms(r"(?:jquery[-.]?ui|jqueryui)"), [("0", "1.13.2", "CVE-2022-31160", "medium")]),
    ("Bootstrap", _forms(r"(?:twitter-)?bootstrap(?:\.bundle)?"),
     [("0", "3.4.1", "CVE-2019-8331", "medium"), ("4", "4.3.1", "CVE-2019-8331", "medium")]),
    ("Lodash", _forms(r"lodash(?:\.js)?"), [("0", "4.17.21", "CVE-2021-23337", "medium")]),
    ("Moment.js", _forms(r"moment(?:\.js)?(?:-with-locales)?"), [("0", "2.29.4", "CVE-2022-31129", "medium")]),
    ("Handlebars", _forms(r"handlebars(?:\.js)?(?:\.runtime)?"), [("0", "4.7.7", "CVE-2021-23369", "medium")]),
    ("AngularJS", _forms(r"angular(?:\.js|js)?"), [("0", "1.8.0", "CVE-2020-7676", "medium")]),
)


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in text.split(".")) + (0,) * (3 - len(text.split(".")))


def outdated(src: str) -> tuple[str, str, str, str, str] | None:
    """(library, version, fixed_in, advisory, severity) when a script URL names an old release."""
    for library, pattern, ranges in _LIBRARIES:
        match = pattern.search(src) or (_WP_JQUERY.search(src) if library == "jQuery" else None)
        if not match:
            continue
        found = next(g for g in match.groups() if g)
        for start, fixed, advisory, severity in ranges:
            if _version(start) <= _version(found) < _version(fixed):
                return library, found, fixed, advisory, severity
        return None
    return None


class JsLibraryCheck(Check):
    """Flags front-end libraries whose version, as stated in the script URL, is older
    than a published security fix."""

    id = "js-library"
    title = "Outdated JavaScript library"
    mode = "passive"

    def analyze(self, url: str, response: httpx.Response) -> list[Finding]:
        if not H.is_html(response):
            return []
        findings, seen = [], set()
        for src in _SRC.findall(H.body_text(response)):
            hit = outdated(src.replace("&amp;", "&").replace("&#038;", "&"))
            if not hit or hit[:2] in seen:
                continue
            seen.add(hit[:2])
            library, version, fixed, advisory, severity = hit
            findings.append(Finding(
                check_id=self.id, title=f"{library} {version} has a known vulnerability",
                severity=severity, url=url,
                evidence=f"The page loads {src[:200]}. {advisory} was fixed in {fixed}.",
                remediation=f"Upgrade {library} to {fixed} or later and retest the pages that use it.",
                confidence="tentative", key=f"{library}:{version}"))
        return findings
