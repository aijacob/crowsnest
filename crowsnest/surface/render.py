"""Turn a run into something to read: terminal, HTML, Markdown, or data formats.

The HTML and Markdown are written for the person who has to decide what to fix, in
the order they should fix it. Page titles, headers and file names come from whoever
controls the scanned host, so all of it is escaped.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime

from ..engine import ScanResult
from ..findings import SEVERITIES, Finding
from ..report import render as render_scan
from .plain import why

FORMATS = ("html", "md", "json", "sarif", "csv", "junit")
URGENT = ("critical", "high", "medium")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def issues(doc: dict) -> list[dict]:
    """The same problem in ten places is one job. Group by problem, worst first."""
    groups: dict[tuple, dict] = {}
    for f in doc["findings"]:
        g = groups.setdefault((f["check_id"], f["title"]), {**f, "places": []})
        g["places"].append(f)
        if _RANK[f["severity"]] > _RANK[g["severity"]]:
            g["severity"] = f["severity"]
    return sorted(groups.values(), key=lambda g: (-_RANK[g["severity"]], g["confidence"] != "firm",
                                                  -len(g["places"]), g["title"]))


def grade(doc: dict) -> tuple[str, str]:
    """A letter anyone can check by counting. Based on confirmed problems only."""
    if not doc["sites_checked"]:
        return "", "Not graded: only public records were read."
    firm = [g for g in issues(doc) if g["confidence"] == "firm"]
    count = {s: sum(g["severity"] == s for g in firm) for s in SEVERITIES}
    if count["critical"]:
        return "F", "F means something critical is open right now."
    if count["high"]:
        return "D", "D means at least one high-severity problem."
    if count["medium"] > 3:
        return "C", "C means more than three medium problems."
    if count["medium"]:
        return "B", "B means one to three medium problems, nothing worse."
    return "A", "A means nothing of medium severity or above."


def place(url: str) -> str:
    return url[6:].rstrip("/") if url.startswith("dns://") else url


def headline(doc: dict) -> str:
    urgent = [g for g in issues(doc) if g["severity"] in URGENT]
    if not urgent:
        return "No serious problems found." if doc["sites_checked"] else "No serious problems in public records."
    n = len(urgent)
    return f"{n} thing{'s' if n != 1 else ''} to fix first."


def script_rows(doc: dict) -> list[tuple[str, list[str]]]:
    """(site, outside hosts its pages load scripts from)."""
    return [(h["name"], h["web"]["scripts"]) for h in live_hosts(doc) if h["web"].get("scripts")]


SCRIPTS_NOTE = "A script runs with the full rights of the page it is on. Remove what you no longer use."


def live_hosts(doc: dict) -> list[dict]:
    return [h for h in doc["hosts"].values() if h["state"] in ("live", "dangling")]


def coverage(doc: dict) -> list[str]:
    """What this run could not see. Always shown."""
    notes = []
    for s in doc["sources"]:
        if not s["ok"]:
            notes.append(f"{s['name']} did not answer ({s['error']}), so names only it knows may be missing.")
    if not doc["verified"]:
        notes.append(f"Ownership of {doc['domain']} is not verified, so no site was contacted. "
                     f"Run: crowsnest verify {doc['domain']}")
    for name, reason in doc["unreachable"].items():
        text = "redirects to a site outside this domain" if reason.startswith("out_of_scope") else "did not answer"
        notes.append(f"{name} {text}, so its pages were not checked.")
    if doc["sites_checked"]:
        for h in live_hosts(doc):
            if h["state"] == "live" and not h["web"] and h["name"] not in doc["unreachable"]:
                notes.append(f"{h['name']} has an internal address, so it was not contacted.")
    unsure = [h["name"] for h in doc["hosts"].values() if h["state"] == "unknown"]
    if unsure:
        notes.append(f"DNS gave no clear answer for {', '.join(unsure[:5])}"
                     + (f" and {len(unsure) - 5} more." if len(unsure) > 5 else "."))
    if doc.get("cert_watch") and not doc.get("certs_ok"):
        notes.append("The certificate transparency log could not be read, so new-certificate "
                     "alerts are paused for this run.")
    stale = sum(not f["rechecked"] for f in doc["findings"])
    if stale:
        notes.append(f"{stale} earlier finding{'s' if stale != 1 else ''} could not be rechecked this time "
                     f"and {'are' if stale != 1 else 'is'} still listed.")
    lived_with = doc.get("accepted") or []
    if lived_with:
        n = len(lived_with)
        groups = list(dict.fromkeys(f"{f['title']} ({f['accepted']['reason']}, until {f['accepted']['until']})"
                                    for f in lived_with))
        notes.append(f"{n} finding{'s are' if n != 1 else ' is'} accepted for now: {'; '.join(groups[:5])}"
                     + ("." if len(groups) <= 5 else "; and more in the JSON."))
    if doc["truncated"]:
        notes.append("There are more hosts than the limit. Raise --max-hosts to include them.")
    return notes


def _date(iso: str | None) -> str:
    if not iso:
        return ""
    d = datetime.fromisoformat(iso)
    return f"{d.day} {d.strftime('%B %Y, %H:%M')} UTC"


# ---- terminal ----

def _printable(text: str) -> str:
    """Drop control characters, so a page title cannot rewrite the terminal."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]", " ", str(text))


def to_terminal(doc: dict) -> str:
    out = ["", f"{doc['domain']}: {headline(doc)}"]
    letter, _ = grade(doc)
    hosts = live_hosts(doc)
    out.append((f"Grade {letter}, " if letter else "") + f"{len(hosts)} live hosts, "
               f"{sum(s['ok'] for s in doc['sources'])} of {len(doc['sources'])} sources answered")
    if doc["previous"]:
        out += ["", f"Since {_date(doc['previous'])}:"]
        out += [f"  {_printable(c['text'])}" for c in doc["changes"][:15]] or ["  No changes."]
        if len(doc["changes"]) > 15:
            out.append(f"  and {len(doc['changes']) - 15} more")
    shown = [g for g in issues(doc) if g["severity"] != "info"]
    if shown:
        out += ["", "Problems:"]
        for g in shown[:12]:
            where = place(g["places"][0]["url"]) + (f" and {len(g['places']) - 1} more" if len(g["places"]) > 1 else "")
            out.append(f"  {g['severity']:<8}  {_printable(g['title'])}  ({_printable(where)})")
        if len(shown) > 12:
            out.append(f"  and {len(shown) - 12} more in the report")
    out += ["", "Hosts:"]
    width = min(48, max((len(h["name"]) for h in hosts), default=0))
    for h in hosts[:40]:
        web = h["web"]
        about = f"{web['status']}  {web['title']}" if web else ", ".join(h["networks"]) or h["state"]
        out.append(f"  {h['name']:<{width}}  {_printable(about)[:70]}")
    if len(hosts) > 40:
        out.append(f"  and {len(hosts) - 40} more in the report")
    notes = coverage(doc)
    if notes:
        out += ["", "Not covered:"] + [f"  {_printable(n)}" for n in notes[:8]]
    return "\n".join(out) + "\n"


# ---- Markdown ----

def _md(text: str) -> str:
    text = html.escape(" ".join(_printable(text).split()), quote=False)
    text = re.sub(r"([\\`*_{}\[\]()#+!|~])", r"\\\1", text)
    return re.sub(r"@(?=\w)", "@\u200b", text)  # no accidental mentions on GitHub


def to_markdown(doc: dict) -> str:
    letter, meaning = grade(doc)
    out = [f"# {_md(doc['domain'])}", "", f"**{headline(doc)}** " + (f"Grade {letter}. " if letter else "")
           + f"{len(live_hosts(doc))} live hosts. {_date(doc['finished'])}.", ""]
    if doc["previous"]:
        out += [f"## Changed since {_date(doc['previous'])}", ""]
        out += [f"- {_md(c['text'])}" for c in doc["changes"]] or ["No changes."]
        out.append("")
    grouped = issues(doc)
    for title, chosen in (("Fix first", [g for g in grouped if g["severity"] in URGENT]),
                          ("Worth doing", [g for g in grouped if g["severity"] not in URGENT])):
        if not chosen:
            continue
        out += [f"## {title}", ""]
        for g in chosen:
            out += [f"### {_md(g['title'])}", "", f"{g['severity'].capitalize()}. {_md(why(g['check_id']))}", "",
                    f"**Fix:** {_md(g['remediation'])}", ""]
            out += [f"- {_md(place(f['url']))}: {_md(f['evidence'])}" for f in g["places"][:10]]
            if len(g["places"]) > 10:
                out.append(f"- and {len(g['places']) - 10} more")
            out.append("")
    out += ["## Hosts", "", "| Host | Answers | Network |", "|---|---|---|"]
    for h in live_hosts(doc):
        web = h["web"]
        answers = f"{web['status']} {web['title']}" if web else h["state"]
        out.append(f"| {_md(h['name'])} | {_md(answers)} | {_md(h['provider'] or ', '.join(h['networks']))} |")
    scripts = script_rows(doc)
    if scripts:
        out += ["", "## Scripts from other companies", "", SCRIPTS_NOTE, "", "| Site | Loads scripts from |", "|---|---|"]
        out += [f"| {_md(name)} | {_md(', '.join(hosts))} |" for name, hosts in scripts]
    notes = coverage(doc)
    if notes:
        out += ["", "## Not covered", ""] + [f"- {_md(n)}" for n in notes]
    out += ["", _md(meaning), ""]
    return "\n".join(out)


# ---- HTML ----

_CSS = """
:root{--paper:#f7f5f0;--ink:#0b2236;--soft:#51616f;--line:#d9d4c7;--card:#fffefb;--amber:#b45309;--red:#a61b1b;
--green:#1f6f43;--blue:#1d5f91}
@media (prefers-color-scheme:dark){:root{--paper:#081726;--ink:#eaf0f5;--soft:#9fb1c1;--line:#21384c;--card:#0d2135;
--amber:#fbbf24;--red:#ff8f85;--green:#7bd3a0;--blue:#8fcbf3}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 Charter,"Bitstream Charter","Sitka Text",Cambria,serif}
main{max-width:860px;margin:0 auto;padding:40px 20px 72px}
h1,h2,h3,table,.meta,summary,.sev,.grade{font-family:"Avenir Next",Avenir,"Segoe UI",Roboto,"Helvetica Neue",sans-serif}
h1{font-size:clamp(28px,6vw,44px);line-height:1.1;margin:0;letter-spacing:-.02em;overflow-wrap:anywhere}
h2{font-size:22px;margin:48px 0 12px;letter-spacing:-.01em}
h3{font-size:18px;line-height:1.3;margin:0 0 6px}
p{margin:0 0 10px;max-width:66ch}
.top{display:flex;gap:20px;justify-content:space-between;align-items:flex-start;border-bottom:3px solid var(--ink);padding-bottom:24px}
.lead{font-size:20px;margin:12px 0 0}
.meta{color:var(--soft);font-size:14px;margin:6px 0 0}
.grade{font-size:64px;line-height:.9;font-weight:700;flex:none}
.grade.A,.grade.B{color:var(--green)}.grade.C{color:var(--amber)}.grade.D,.grade.F{color:var(--red)}
ul{padding-left:20px;margin:0}li{margin:6px 0;overflow-wrap:anywhere}
.changes{list-style:none;padding:0}.changes li{padding:8px 0 8px 14px;border-left:4px solid var(--line);margin:0 0 6px}
.changes .alert{border-color:var(--red)}.changes .look{border-color:var(--amber)}.changes .good{border-color:var(--green)}
.issue{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:18px 20px;margin:0 0 14px}
.sev{font-size:13px;font-weight:600;margin:0 0 4px}
.critical,.high{color:var(--red)}.medium{color:var(--amber)}.low{color:var(--blue)}.info{color:var(--soft)}
.fix{border-top:1px solid var(--line);margin:12px 0 0;padding-top:12px;max-width:none}
.minor{border-top:1px solid var(--line);padding:14px 0}.minor h3{font-size:16px;margin:0 0 2px}.minor p{font-size:15px;margin:0}
.minor .sev{display:inline;font-size:13px;margin-left:8px}
details{margin-top:8px}summary{cursor:pointer;font-size:14px;color:var(--soft)}
details li{font-size:14px}
code,.host{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:.88em;overflow-wrap:anywhere}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:9px 14px 9px 0;border-bottom:1px solid var(--line)}
th{color:var(--soft);font-weight:600}
td.host{white-space:nowrap}
.no{color:var(--soft)}
a:focus-visible,summary:focus-visible{outline:2px solid var(--blue);outline-offset:3px}
@media print{body{background:#fff}.issue{break-inside:avoid}}
"""


def _places_html(g: dict, opened: bool) -> str:
    e = html.escape
    where = []
    for f in g["places"]:
        since = f"since {_date(f['first_seen']).split(',')[0]}" + ("" if f["rechecked"] else ", not rechecked this time")
        where.append(f"<li><span class='host'>{e(place(f['url']))}</span><br>{e(f['evidence'])} "
                     f"<span class='no'>({e(since)})</span></li>")
    n = len(where)
    return (f"<details{' open' if opened else ''}><summary>Seen in {n} place{'s' if n != 1 else ''}</summary>"
            f"<ul>{''.join(where[:50])}"
            + (f"<li>and {n - 50} more in the JSON report</li>" if n > 50 else "") + "</ul></details>")


def _severity(g: dict) -> str:
    return g["severity"].capitalize() + ("" if g["confidence"] == "firm" else ", worth confirming")


def _issue_html(g: dict) -> str:
    e = html.escape
    return (f"<article class='issue'><p class='sev {g['severity']}'>{_severity(g)}</p>"
            f"<h3>{e(g['title'])}</h3><p>{e(why(g['check_id']))}</p>{_places_html(g, len(g['places']) <= 2)}"
            f"<p class='fix'><strong>Fix:</strong> {e(g['remediation'])}</p></article>")


def _minor_html(g: dict) -> str:
    e = html.escape
    return (f"<article class='minor'><h3>{e(g['title'])}<span class='sev {g['severity']}'>{_severity(g)}</span></h3>"
            f"<p>{e(g['remediation'])}</p>{_places_html(g, False)}</article>")


def to_html(doc: dict) -> str:
    e = html.escape
    letter, meaning = grade(doc)
    grouped = issues(doc)
    first = [g for g in grouped if g["severity"] in URGENT]
    later = [g for g in grouped if g["severity"] not in URGENT]
    parts = []
    if doc["previous"]:
        items = "".join(f"<li class='{c['level']}'>{e(c['text'])}</li>" for c in doc["changes"])
        parts.append(f"<h2>What changed since {e(_date(doc['previous']))}</h2>"
                     + (f"<ul class='changes'>{items}</ul>" if items else "<p>Nothing changed.</p>"))
    if first:
        parts.append("<h2>Fix first</h2>" + "".join(map(_issue_html, first)))
    if later:
        parts.append("<h2>Worth doing</h2>" + "".join(map(_minor_html, later)))
    rows = []
    for h in live_hosts(doc):
        web = h["web"]
        if web:
            answers = f"{web['status']} {web['title']}".strip()
            if web["redirects_to"]:
                answers += f" (goes to {web['redirects_to'][:80]})"
        else:
            answers = ("points at a missing name" if h["state"] == "dangling"
                       else f"not contacted, {'did not answer' if h['name'] in doc['unreachable'] else 'see below'}"
                       if doc["sites_checked"] else "not contacted")
        rows.append(f"<tr><td class='host'>{e(h['name'])}</td><td>{e(answers)}</td>"
                    f"<td>{e(h['provider'] or ', '.join(h['networks']))}</td></tr>")
    parts.append(f"<h2>Your {len(rows)} live host{'s' if len(rows) != 1 else ''}</h2><div class='wrap'><table><thead><tr>"
                 "<th>Host</th><th>What answers</th><th>Where it runs</th></tr></thead>"
                 f"<tbody>{''.join(rows)}</tbody></table></div>")
    scripts = script_rows(doc)
    if scripts:
        parts.append(f"<h2>Scripts from other companies</h2><p>{SCRIPTS_NOTE}</p><div class='wrap'><table><thead><tr>"
                     "<th>Site</th><th>Loads scripts from</th></tr></thead><tbody>"
                     + "".join(f"<tr><td class='host'>{e(name)}</td><td>{e(', '.join(hosts))}</td></tr>"
                               for name, hosts in scripts) + "</tbody></table></div>")
    notes = coverage(doc)
    ok = [s["name"] for s in doc["sources"] if s["ok"]]
    cert_line = (f" {len(doc['certs'])} certificate(s) seen in CT logs in the last 120 days."
                 if doc.get("certs_ok") else "")
    parts.append("<h2>What this run covered</h2>"
                 f"<p>Public sources that answered: {e(', '.join(ok) or 'none')}.{e(cert_line)}</p>"
                 + (f"<ul>{''.join(f'<li>{e(n)}</li>' for n in notes)}</ul>" if notes else "")
                 + f"<p class='no'>{e(meaning)}</p>")
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            "<meta name='viewport' content='width=device-width,initial-scale=1'><meta name='robots' content='noindex'>"
            f"<title>{e(doc['domain'])} security report</title><style>{_CSS}</style></head><body><main>"
            f"<header class='top'><div><h1>{e(doc['domain'])}</h1><p class='lead'>{e(headline(doc))}</p>"
            f"<p class='meta'>{e(_date(doc['finished']))}, crowsnest {e(doc['version'])}</p></div>"
            + (f"<div class='grade {letter}' role='img' aria-label='Grade {letter}'>{letter}</div>" if letter else "")
            + f"</header>{''.join(parts)}</main></body></html>")


# ---- data formats ----

def as_scan_result(doc: dict) -> ScanResult:
    findings = [Finding(f["check_id"], f["title"], f["severity"], f["url"], f["evidence"], f["remediation"],
                        f["confidence"], f["key"]) for f in doc["findings"]]
    return ScanResult(targets=[doc["domain"]], findings=findings)


def render(doc: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True)
    writers = {"html": to_html, "md": to_markdown}
    if fmt in writers:
        return writers[fmt](doc)
    if fmt not in FORMATS:
        raise ValueError(f"unknown format: {fmt}")
    return render_scan(as_scan_result(doc), fmt)


def alert_text(doc: dict) -> str:
    """The message sent when something changed."""
    lines = [f"{doc['domain']}: {len(doc['changes'])} change(s) since {_date(doc['previous'])}"]
    lines += [f"- {_printable(c['text'])}" for c in doc["changes"][:10]]
    if len(doc["changes"]) > 10:
        lines.append(f"- and {len(doc['changes']) - 10} more")
    return "\n".join(lines)
