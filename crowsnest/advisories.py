"""Live lookups for `--cve`: which published flaws affect the versions a site shows.

Libraries loaded from a public CDN name their npm package and version in the address, so OSV can say
exactly which advisories apply. Server banners are looked up at NVD. Only product names and versions are
sent, never the site's address. When NVD cannot be reached, the small dataset in `cve.py` is used instead.

This is awareness, not exploitation: nothing is fetched from or sent to the site because of a match.
"""

from __future__ import annotations

import asyncio
import re

import httpx

from . import cve
from .checks.end_of_support import distribution
from .findings import SEVERITIES, Finding

OSV = "https://api.osv.dev/v1/query"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_LIBRARIES = 40
MAX_BANNERS = 5       # NVD allows 5 requests in 30 seconds without a key
_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# https://cdn.jsdelivr.net/npm/NAME@1.2.3/..., https://unpkg.com/NAME@1.2.3/..., https://esm.sh/NAME@1.2.3
_AT = re.compile(r"^https?://(?:cdn\.jsdelivr\.net/npm|unpkg\.com|esm\.sh(?:/v\d+)?|esm\.run|cdn\.skypack\.dev|"
                 r"ga\.jspm\.io/npm:?)/?((?:@[a-z0-9._-]+/)?[a-z0-9._-]+)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?=[/?#]|$)",
                 re.IGNORECASE)
_COMBINED = re.compile(r"^https?://cdn\.jsdelivr\.net/combine/(.+)$", re.IGNORECASE)
_COMBINED_ITEM = re.compile(r"^npm/((?:@[a-z0-9._-]+/)?[a-z0-9._-]+)@(\d+\.\d+\.\d+)(?=/|$)", re.IGNORECASE)
_CDNJS = re.compile(r"^https?://cdnjs\.cloudflare\.com/ajax/libs/([A-Za-z0-9._-]+)/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/")
_GOOGLE = re.compile(r"^https?://ajax\.googleapis\.com/ajax/libs/([a-z0-9._-]+)/(\d+\.\d+\.\d+)/")
_JQUERY = re.compile(r"^https?://code\.jquery\.com/jquery-(\d+\.\d+\.\d+)(?:\.slim)?(?:\.min)?\.js")
# cdnjs and Google call some libraries by another name than npm does.
_NPM_NAME = {
    "angular.js": "angular", "angularjs": "angular", "lodash.js": "lodash", "moment.js": "moment",
    "handlebars.js": "handlebars", "highlight.js": "highlight.js", "chart.js": "chart.js", "three.js": "three",
    "twitter-bootstrap": "bootstrap", "jqueryui": "jquery-ui", "underscore.js": "underscore", "backbone.js": "backbone",
    "mustache.js": "mustache", "bootstrap-table": "bootstrap-table", "vue": "vue", "socket.io": "socket.io-client",
    "pdf.js": "pdfjs-dist", "video.js": "video.js", "ember.js": "ember-source", "knockout": "knockout",
}
_BANNER = re.compile(r"([A-Za-z][A-Za-z-]*)/(\d+(?:\.\d+){1,2}[a-z]?)")
_NVD_PRODUCT = {"nginx": "f5:nginx", "apache": "apache:http_server", "php": "php:php", "openssl": "openssl:openssl"}


def cdn_packages(sources: list[str]) -> list[tuple[str, str, str]]:
    """(npm package, version, script address) for scripts that say both."""
    out = []
    for raw in sources:
        src = "https:" + raw if raw.startswith("//") else raw
        combined = _COMBINED.match(src)
        if combined:
            out += [(m.group(1).lower(), m.group(2), src)
                    for m in map(_COMBINED_ITEM.match, combined.group(1).split(",")) if m]
            continue
        at = _AT.match(src)
        named = _CDNJS.match(src) or _GOOGLE.match(src)
        jquery = _JQUERY.match(src)
        if at:
            out.append((at.group(1).lower(), at.group(2), src))
        elif named:
            name = named.group(1).lower()
            out.append((_NPM_NAME.get(name, name), named.group(2), src))
        elif jquery:
            out.append(("jquery", jquery.group(1), src))
    return out


def _version(text: str) -> tuple:
    """Comparable form of 1.2.3 and of OpenSSL's 1.1.1k."""
    return tuple((int(n), letter) for n, letter in re.findall(r"(\d+)([a-z]?)", text))[:4]


# ---- libraries, at OSV ----

def _osv_severity(vuln: dict) -> str:
    word = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    return {"moderate": "medium"}.get(word, word if word in SEVERITIES else "medium")


def _way_out(vulns: list[dict], name: str, version: str) -> str | None:
    """What to upgrade to, in words, so every listed flaw is fixed. None when one has no fix yet."""
    here = _version(version)
    goal: tuple[tuple, str] | None = None
    for vuln in vulns:
        fixes, last = [], []
        for affected in vuln.get("affected", []):
            if (affected.get("package") or {}).get("name", "").lower() != name:
                continue
            for event in (e for r in affected.get("ranges", []) for e in r.get("events", [])):
                fixes += [event["fixed"]] if "fixed" in event else []
                last += [event["last_affected"]] if "last_affected" in event else []
        # 3.0.0-alpha.0 is where the fix landed; 3.0.0 is what people can install.
        fixes = [str(f).split("-")[0] for f in fixes if _version(str(f)) > here]
        last = [str(f) for f in last if _version(str(f)) >= here]
        if fixes:
            step = min(((_version(f), f"{f} or later") for f in fixes))
        elif last:
            step = max(((_version(f), f"a version newer than {f}") for f in last))
        else:
            return None
        goal = max(goal, step) if goal else step
    return goal[1] if goal else None


async def _library(client: httpx.AsyncClient, name: str, version: str, page: str, src: str) -> Finding | None:
    resp = await client.post(OSV, json={"package": {"name": name, "ecosystem": "npm"}, "version": version}, timeout=20)
    resp.raise_for_status()
    vulns = [v for v in resp.json().get("vulns") or [] if isinstance(v, dict) and not v.get("withdrawn")]
    if not vulns:
        return None
    vulns.sort(key=lambda v: -_RANK[_osv_severity(v)])
    names = [next((a for a in v.get("aliases") or [] if str(a).startswith("CVE-")), str(v.get("id"))) for v in vulns]
    names = list(dict.fromkeys(names))
    malware = any(str(v.get("id", "")).startswith("MAL-") for v in vulns)
    worst = "critical" if malware else _osv_severity(vulns[0])
    way_out = _way_out(vulns, name, version)
    more = f" and {len(names) - 5} more" if len(names) > 5 else ""
    return Finding(
        check_id="cve-known",
        title=f"{name} {version} is known malware" if malware else f"{name} {version} has known vulnerabilities",
        severity=worst, url=page,
        evidence=f"The page loads {src[:200]}. OSV lists {', '.join(names[:5])}{more} for this version.",
        remediation=f"Upgrade {name} to {way_out} and test the pages that use it." if way_out
        else f"No version fixes all of them yet. Check whether the page can do without {name}.",
        confidence="firm" if malware else "tentative", key=f"npm:{name}:{version}")


# ---- servers, at NVD ----

def _applies(cve_item: dict, product: str, version: str) -> bool:
    """True when the record names this version or a range around it. Records that say "all versions" are
    left out: most are decades old and would bury the ones that matter."""
    here = _version(version)
    for config in cve_item.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                parts = str(match.get("criteria", "")).split(":")
                if not match.get("vulnerable") or len(parts) < 6 or ":".join(parts[3:5]) != product:
                    continue
                bounds = [match.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                                 "versionEndIncluding", "versionEndExcluding")]
                if parts[5] not in ("*", "-"):
                    if _version(parts[5]) == here:
                        return True
                    continue
                if not (bounds[2] or bounds[3]):
                    continue
                if ((bounds[0] and here < _version(bounds[0])) or (bounds[1] and here <= _version(bounds[1]))
                        or (bounds[2] and here > _version(bounds[2])) or (bounds[3] and here >= _version(bounds[3]))):
                    continue
                return True
    return False


def _nvd_severity(item: dict) -> str:
    metrics = item.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for metric in metrics.get(key) or []:
            word = str((metric.get("cvssData") or {}).get("baseSeverity", "")).lower()
            if word in SEVERITIES:
                return word
    return "low"


async def _server(client: httpx.AsyncClient, product: str, version: str, url: str) -> Finding | None:
    cpe = _NVD_PRODUCT[product.lower()]
    resp = await client.get(NVD, params={"cpeName": f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*",
                                         "resultsPerPage": 2000, "noRejected": ""}, timeout=40)
    resp.raise_for_status()
    items = [v["cve"] for v in resp.json()["vulnerabilities"] if _applies(v["cve"], cpe, version)]
    if not items:
        return None
    items.sort(key=lambda c: ("cisaExploitAdd" not in c, -_RANK[_nvd_severity(c)], c["id"]))
    used = [c["id"] for c in items if "cisaExploitAdd" in c]
    worst = max((_nvd_severity(c) for c in items), key=_RANK.get)
    ids = [c["id"] for c in items]
    more = f" and {len(ids) - 6} more" if len(ids) > 6 else ""
    attacked = f" Attackers are known to use {', '.join(used[:5])} (CISA's list)." if used else ""
    # A distribution may have patched it without changing the number, so the version alone never proves
    # more than "high", and only with a flaw that is in use.
    severity = "high" if used else min(worst, "medium", key=_RANK.get)
    return Finding(
        check_id="cve-known", title=f"{product} {version} has known CVEs", severity=severity, url=url,
        evidence=f"Disclosed {product}/{version} matches {len(ids)} CVE{'s' if len(ids) != 1 else ''} at NVD: "
                 f"{', '.join(ids[:6])}{more}.{attacked} Judged by version number only.",
        remediation=f"Upgrade {product} to a fixed release and re-scan. If your Linux distribution ships it, check "
                    "whether it already has the patches.",
        confidence="tentative", key=f"{product}:{version}")


async def enrich_live(client: httpx.AsyncClient, findings: list[Finding],
                      libraries: dict[tuple[str, str], tuple[str, str]]) -> tuple[list[Finding], list[tuple[str, str]]]:
    """New findings, and the sources that could not be asked with the reason."""
    out: list[Finding] = []
    failed: dict[str, str] = {}
    gate = asyncio.Semaphore(6)

    async def library(name: str, version: str, page: str, src: str) -> Finding | None:
        async with gate:
            try:
                return await _library(client, name, version, page, src)
            except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
                failed[OSV] = type(exc).__name__
                return None

    asked = await asyncio.gather(*(library(n, v, page, src)
                                   for (n, v), (page, src) in list(libraries.items())[:MAX_LIBRARIES]))
    out += [f for f in asked if f]

    banners: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        if f.check_id == "info-disclosure":
            for product, version in _BANNER.findall(f.evidence):
                if product.lower() in _NVD_PRODUCT:
                    banners.setdefault((product, version), []).append(f)
    down = False
    for number, ((product, version), where) in enumerate(banners.items()):
        hit = None
        if not down and number < MAX_BANNERS:
            try:
                hit = await _server(client, product, version, where[0].url)
            except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
                failed[NVD], down = type(exc).__name__, True
        if down or number >= MAX_BANNERS:
            out += cve.enrich(where)
        elif hit:
            # Packaged by a distribution: the fixes are usually in, whatever the number says.
            out += [Finding(**{**vars(hit), "url": f.url,
                               "severity": "low" if distribution(f.evidence) else hit.severity}) for f in where]
    return out, list(failed.items())
