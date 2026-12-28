"""Reporters: JSON, SARIF 2.1.0, HTML, CSV, JUnit.

Every reporter carries the full observed evidence per finding, and attaches the
compliance control mapping so a finding can be traced to PCI/ISO/SOC2 obligations.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
from xml.sax.saxutils import escape as xml_escape

from . import __version__
from .compliance import controls_for
from .engine import ScanResult
from .findings import SEVERITIES

_SARIF_LEVEL = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note",
}
_SEV_COLOR = {
    "critical": "#7c1d1d", "high": "#b91c1c", "medium": "#c2410c",
    "low": "#b45309", "info": "#2563eb",
}

FORMATS = ("json", "sarif", "html", "csv", "junit")


def _finding_dict(f) -> dict:
    d = f.to_dict()
    d["compliance"] = controls_for(f.check_id)
    return d


def _counts(result: ScanResult) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in result.findings:
        counts[f.severity] += 1
    return counts


def to_json(result: ScanResult) -> str:
    doc = {
        "tool": "crowsnest",
        "version": __version__,
        "targets": result.targets,
        "summary": {"total": len(result.findings), "by_severity": _counts(result)},
        "findings": [_finding_dict(f) for f in result.findings],
        "errors": result.errors,
        "notes": result.notes,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def to_sarif(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    sarif_results = []
    for f in result.findings:
        rules.setdefault(
            f.check_id,
            {"id": f.check_id, "name": f.check_id, "shortDescription": {"text": f.title}},
        )
        sarif_results.append(
            {
                "ruleId": f.check_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}. {f.evidence} Remediation: {f.remediation}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.url}}}],
                "partialFingerprints": {"crowsnest/v1": f.fingerprint},
                "properties": {
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "compliance": controls_for(f.check_id),
                },
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "crowsnest",
                        "version": __version__,
                        "informationUri": "https://github.com/aijacob/crowsnest",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def _cell(value: str) -> str:
    """Evidence quotes the target. Stop a spreadsheet from running it as a formula."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "check_id", "title", "url", "confidence", "fingerprint",
                "evidence", "remediation"])
    for f in result.findings:
        w.writerow([_cell(v) for v in (f.severity, f.check_id, f.title, f.url, f.confidence,
                                       f.fingerprint, f.evidence, f.remediation)])
    return buf.getvalue()


def _xml(value: str) -> str:
    """Safe inside XML text and double-quoted attributes."""
    clean = re.sub(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "", str(value))
    return xml_escape(clean, {'"': "&quot;", "\n": "&#10;"})


def to_junit(result: ScanResult) -> str:
    counts = _counts(result)
    failures = sum(counts[s] for s in ("medium", "high", "critical"))
    lines = ['<?xml version="1.0" encoding="UTF-8"?>']
    lines.append(
        f'<testsuite name="crowsnest" tests="{len(result.findings)}" '
        f'failures="{failures}">'
    )
    for f in result.findings:
        name = _xml(f"{f.check_id}: {f.title} @ {f.url}")
        lines.append(f'  <testcase name="{name}" classname="{_xml(f.check_id)}">')
        msg = _xml(f"[{f.severity}] {f.evidence} Remediation: {f.remediation}")
        tag = "failure" if f.severity in ("medium", "high", "critical") else "system-out"
        if tag == "failure":
            lines.append(f'    <failure message="{msg}"/>')
        else:
            lines.append(f"    <system-out>{msg}</system-out>")
        lines.append("  </testcase>")
    lines.append("</testsuite>")
    return "\n".join(lines)


def to_html(result: ScanResult) -> str:
    counts = _counts(result)
    e = html.escape
    chips = " ".join(
        f'<span class="chip" style="background:{_SEV_COLOR[s]}">{s}: {counts[s]}</span>'
        for s in reversed(SEVERITIES) if counts[s]
    ) or '<span class="chip" style="background:#16a34a">no findings</span>'
    rows = []
    for f in result.findings:
        comp = controls_for(f.check_id)
        comp_txt = "; ".join(
            f"{fw}: {', '.join(ids)}" for fw, ids in comp.items()
        ) or "&mdash;"
        rows.append(
            "<tr>"
            f'<td><span class="sev" style="background:{_SEV_COLOR[f.severity]}">{f.severity}</span></td>'
            f"<td>{e(f.title)}<div class='cid'>{e(f.check_id)}</div></td>"
            f"<td class='url'>{e(f.url)}</td>"
            f"<td>{e(f.evidence)}</td>"
            f"<td>{e(f.remediation)}</td>"
            f"<td class='comp'>{comp_txt}</td>"
            "</tr>"
        )
    body = "\n".join(rows) or (
        '<tr><td colspan="6" style="text-align:center;padding:24px">No findings.</td></tr>'
    )
    targets = ", ".join(e(t) for t in result.targets)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>crowsnest report</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font: 15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif; margin:0; padding:24px;
  background:#f8fafc; color:#0f172a; }}
@media (prefers-color-scheme: dark) {{ body {{ background:#0b1220; color:#e2e8f0; }}
  table {{ background:#111a2e !important; }} th {{ background:#0b1220 !important; }}
  tr:nth-child(even) td {{ background:#0e1729 !important; }} }}
h1 {{ font-size:20px; margin:0 0 4px; }}
.meta {{ color:#64748b; font-size:13px; margin-bottom:16px; }}
.chips {{ margin-bottom:20px; }}
.chip {{ color:#fff; border-radius:999px; padding:4px 12px; font-size:13px; margin-right:6px;
  display:inline-block; }}
table {{ width:100%; border-collapse:collapse; background:#fff; border-radius:10px;
  overflow:hidden; box-shadow:0 1px 3px rgba(0,0,0,.08); }}
th,td {{ text-align:left; padding:10px 12px; vertical-align:top; font-size:13.5px;
  border-bottom:1px solid rgba(100,116,139,.18); }}
th {{ background:#f1f5f9; font-size:12px; text-transform:uppercase; letter-spacing:.04em;
  color:#475569; }}
.sev {{ color:#fff; border-radius:6px; padding:2px 8px; font-size:12px; text-transform:uppercase; }}
.cid {{ color:#64748b; font-size:11.5px; margin-top:2px; font-family:ui-monospace,monospace; }}
.url {{ font-family:ui-monospace,monospace; font-size:12px; word-break:break-all; max-width:220px; }}
.comp {{ font-size:11.5px; color:#64748b; max-width:160px; }}
</style></head><body>
<h1>crowsnest security report</h1>
<div class="meta">crowsnest {e(__version__)} &middot; targets: {targets} &middot;
{len(result.findings)} finding(s)</div>
{"".join(f"<p>{e(n)}</p>" for n in result.notes)}
<div class="chips">{chips}</div>
<table>
<thead><tr><th>Severity</th><th>Finding</th><th>URL</th><th>Evidence</th>
<th>Remediation</th><th>Compliance</th></tr></thead>
<tbody>
{body}
</tbody></table>
</body></html>"""


def render(result: ScanResult, fmt: str) -> str:
    fn = {
        "json": to_json, "sarif": to_sarif, "html": to_html,
        "csv": to_csv, "junit": to_junit,
    }.get(fmt)
    if not fn:
        raise ValueError(f"unknown format: {fmt}")
    return fn(result)
