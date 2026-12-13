"""Static mobile-bundle analysis (offline, read-only).

Inspects an Android APK or iOS IPA (both zip archives), a bare Info.plist, or an
extracted directory for common misconfigurations and leaked secrets. It never
executes the app, hooks a runtime, or bypasses protections (no Frida, no pinning
bypass) — it only reads files and reports evidence.
"""

from __future__ import annotations

import plistlib
import re
import zipfile
from pathlib import Path

from .findings import Finding

_TEXT_EXT = {".plist", ".xml", ".json", ".js", ".txt", ".properties", ".strings",
             ".html", ".yaml", ".yml", ".cfg", ".conf", ".pem", ".env"}
_MAX_ENTRY = 2_000_000
_MAX_ENTRIES = 5000

_SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Hardcoded credential", re.compile(
        r"(?i)(api[_-]?key|secret|password|token)\s*[=:]\s*[\"']?[A-Za-z0-9_\-]{16,}")),
]
_CLEARTEXT_RE = re.compile(r"http://[A-Za-z0-9.\-]+")


def _plist_findings(bundle: str, entry: str, raw: bytes) -> list[Finding]:
    try:
        data = plistlib.loads(raw)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    ats = data.get("NSAppTransportSecurity", {})
    out = []
    if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
        out.append(Finding(
            check_id="mobile-ats", title="iOS ATS disabled (arbitrary loads allowed)",
            severity="medium", url=f"{bundle}:{entry}",
            evidence="Info.plist sets NSAppTransportSecurity.NSAllowsArbitraryLoads = true, "
            "permitting plaintext HTTP connections.",
            remediation="Remove NSAllowsArbitraryLoads; allow only specific domains over TLS.",
            key="ats"))
    return out


def _text_findings(bundle: str, entry: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    for label, rx in _SECRET_PATTERNS:
        m = rx.search(text)
        if m:
            snippet = m.group(0)
            if len(snippet) > 12:
                snippet = snippet[:6] + "…" + snippet[-3:]
            out.append(Finding(
                check_id="mobile-secret", title=f"Possible {label} in bundle",
                severity="high", url=f"{bundle}:{entry}",
                evidence=f"Pattern for {label} found (redacted: {snippet}).",
                remediation="Remove secrets from the app bundle; use a server-side exchange "
                "or secure storage. Rotate any exposed credential.",
                confidence="tentative", key=f"secret:{label}:{entry}"))
    if 'android:debuggable="true"' in text:
        out.append(Finding(
            check_id="mobile-debuggable", title="Android app is debuggable",
            severity="high", url=f"{bundle}:{entry}",
            evidence='AndroidManifest declares android:debuggable="true".',
            remediation="Set android:debuggable=false for release builds.",
            key="debuggable"))
    if _CLEARTEXT_RE.search(text):
        host = _CLEARTEXT_RE.search(text).group(0)
        out.append(Finding(
            check_id="mobile-cleartext", title="Cleartext HTTP endpoint in bundle",
            severity="low", url=f"{bundle}:{entry}",
            evidence=f"Reference to a plaintext endpoint: {host}",
            remediation="Use HTTPS for all endpoints; enable cleartextTrafficPermitted=false.",
            confidence="tentative", key=f"cleartext:{entry}"))
    return out


def _scan_bytes(bundle: str, entry: str, raw: bytes) -> list[Finding]:
    out: list[Finding] = []
    if entry.endswith(".plist") or raw[:8] == b"bplist00":
        out += _plist_findings(bundle, entry, raw)
    ext = Path(entry).suffix.lower()
    if ext in _TEXT_EXT or (b"\x00" not in raw[:1024]):
        text = raw.decode("utf-8", "ignore")
        out += _text_findings(bundle, entry, text)
    return out


def analyze(path: str | Path) -> list[Finding]:
    p = Path(path)
    bundle = p.name
    findings: list[Finding] = []
    if p.is_dir():
        for fp in list(p.rglob("*"))[:_MAX_ENTRIES]:
            if fp.is_file() and fp.stat().st_size <= _MAX_ENTRY:
                findings += _scan_bytes(bundle, str(fp.relative_to(p)), fp.read_bytes())
    elif zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            for info in z.infolist()[:_MAX_ENTRIES]:
                if info.is_dir() or info.file_size > _MAX_ENTRY:
                    continue
                try:
                    raw = z.read(info)
                except Exception:
                    continue
                findings += _scan_bytes(bundle, info.filename, raw)
    else:
        findings += _scan_bytes(bundle, p.name, p.read_bytes())
    # dedupe within the bundle
    from .findings import dedupe
    return dedupe(findings)
