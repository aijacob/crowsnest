"""Remember each run, and say what changed since the last one.

The hard part of monitoring is not crying wolf. Three rules keep it honest:

* A host counts as gone only when DNS says so, not because a source was down.
* A finding counts as fixed only when the check that raised it ran again and came
  back clean. Otherwise it is carried forward and marked as not rechecked.
* An address change matters only when the network changes, since CDNs rotate
  addresses on every lookup. Port records belong to an address, so they are compared
  only while the address stays the same.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

SCHEMA = 1
KEEP = 60
FORGET_AFTER = timedelta(days=30)


class SnapshotError(Exception):
    """Saved state exists but cannot be used."""


def default_state_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or os.environ.get("LOCALAPPDATA")
    return (Path(base) if base else Path.home() / ".local" / "share") / "crowsnest"


class Store:
    def __init__(self, root: Path | str | None, domain: str):
        self.dir = Path(root or default_state_dir()) / domain

    def _files(self) -> list[Path]:
        if not self.dir.is_dir():
            return []
        return sorted(p for p in self.dir.iterdir() if re.fullmatch(r"\d{8}T\d{6}Z\.json", p.name))

    def latest(self) -> dict | None:
        files = self._files()
        for path in reversed(files):
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue  # a damaged file: fall back to the run before it
            if isinstance(doc, dict) and doc.get("schema") == SCHEMA:
                return doc
        if files:
            raise SnapshotError(f"no readable snapshot in {self.dir}. Move that folder aside to start again.")
        return None

    def save(self, doc: dict, when: datetime) -> Path:
        self.dir.mkdir(parents=True, exist_ok=True)
        path = self.dir / f"{when.strftime('%Y%m%dT%H%M%SZ')}.json"
        fd, tmp = tempfile.mkstemp(dir=self.dir, suffix=".tmp")  # created readable by you only
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1, ensure_ascii=False, sort_keys=True)
        os.replace(tmp, path)
        for old in self._files()[:-KEEP]:
            old.unlink()
        return path


def merge_findings(previous: list[dict], current: list[dict], rechecked, now: datetime) -> tuple[list[dict], list[dict]]:
    """Returns (findings to report, findings that were fixed)."""
    stamp = now.isoformat()
    before = {f["fingerprint"]: f for f in previous}
    out, fixed = [], []
    for f in current:
        old = before.pop(f["fingerprint"], None)
        out.append({**f, "first_seen": old["first_seen"] if old else stamp, "last_seen": stamp,
                    "rechecked": True})
    for f in before.values():
        if rechecked(f):
            fixed.append(f)
        elif now - datetime.fromisoformat(f["last_seen"]) <= FORGET_AFTER:
            out.append({**f, "rechecked": False})
    return out, fixed


def _change(kind: str, name: str, text: str, level: str = "note") -> dict:
    return {"kind": kind, "name": name, "text": text, "level": level}


def same_address(old: dict, new: dict) -> bool:
    return set(old["ips"]) == set(new["ips"])


def compare_hosts(previous: dict[str, dict], current: dict[str, dict]) -> list[dict]:
    changes = []
    for name in sorted(set(previous) | set(current)):
        old, new = previous.get(name), current.get(name)
        was, now = (old or {}).get("state"), (new or {}).get("state")
        if now == "unknown" or was == "unknown":
            continue
        if now == "live" and was != "live":
            what = "is back online" if old else "is new"
            where = ", ".join(new["networks"]) or ", ".join(new["ips"][:2])
            changes.append(_change("host-new", name, f"{name} {what} ({where})", "look"))
            continue
        if was == "live" and now != "live":
            changes.append(_change("host-gone", name, f"{name} no longer resolves"))
            continue
        if not old or not new or now != "live":
            continue
        if old["cname"] != new["cname"]:
            changes.append(_change("alias", name, f"{name} now points to {new['cname'][0]}" if new["cname"]
                                   else f"{name} is no longer an alias", "look"))
        elif old["networks"] and new["networks"] and old["networks"] != new["networks"]:
            changes.append(_change("moved", name, f"{name} moved from {', '.join(old['networks'])} to "
                                                  f"{', '.join(new['networks'])}", "look"))
        if old["ports_known"] and new["ports_known"] and same_address(old, new):
            opened = sorted(set(new["ports"]) - set(old["ports"]) - {80, 443})
            if opened:
                changes.append(_change("ports", name, f"{name} newly shows open port(s) "
                                                      f"{', '.join(map(str, opened))}", "look"))
    return changes


_RECORDS = {
    "ns": ("Name servers changed", "alert"), "mx": ("Mail servers changed", "look"),
    "spf": ("SPF record changed", "look"), "dmarc": ("DMARC record changed", "look"),
}


def compare_records(domain: str, previous: dict, current: dict) -> list[dict]:
    changes = []
    for key, (label, level) in _RECORDS.items():
        old, new = previous.get(key), current.get(key)
        if old is None or new is None or old == new:  # None means the lookup failed
            continue
        changes.append(_change("record", domain, f"{label}: {', '.join(old) or 'none'} to "
                                                 f"{', '.join(new) or 'none'}", level))
    return changes


def compare_certs(previous: dict, current: dict) -> list[dict]:
    """New certificates since last run. A certificate covering a host that is not in your
    inventory is louder, since it can mean shadow IT or a mis-issued certificate."""
    seen = {c["id"] for c in previous.get("certs", [])}
    known_hosts = set(current.get("hosts", {}))
    changes = []
    for cert in current.get("certs", []):
        if cert["id"] in seen:
            continue
        names = cert["names"]
        shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        unknown = [n for n in names if n not in known_hosts]
        text = f"New certificate for {shown}, issued {cert['not_before']} by {cert['issuer']}"
        if unknown:
            text += f" (covers {unknown[0]}, not in your inventory)"
        changes.append(_change("cert-new", names[0] if names else current["domain"], text,
                               "alert" if unknown else "look"))
    return changes


MAX_SCRIPT_HOSTS = 300


def remember_scripts(previous: dict | None, hosts: dict) -> dict[str, list[str]]:
    """Every outside host each site has ever loaded a script from. Kept between runs, so a tag that comes
    and goes (an A/B test, a page not read this time) is news once and not every other day."""
    out = {k: list(v) for k, v in ((previous or {}).get("script_hosts") or {}).items()}
    for name, host in hosts.items():
        if "scripts" in host.web:
            out[name] = sorted(set(out.get(name, [])) | set(host.web["scripts"]))[:MAX_SCRIPT_HOSTS]
    return out


def compare_scripts(previous: dict, current: dict) -> list[dict]:
    """Outside hosts that started to run scripts on a site. Card skimmers arrive exactly like this, and
    PCI DSS 11.6.1 asks for the alarm."""
    before = previous.get("script_hosts")
    if before is None:  # saved by a version that did not look
        return []
    changes = []
    for name, host in sorted(current["hosts"].items()):
        web = host["web"]
        if name not in before or "scripts" not in web:
            continue
        for source in sorted(set(web["scripts"]) - set(before[name])):
            sensitive = web.get("login")
            changes.append(_change(
                "script-new", name, f"{name} now runs a script from {source}"
                + (", on a site where people type a password" if sensitive else ""), "alert" if sensitive else "look"))
    return changes


def compare(previous: dict, current: dict, fixed: list[dict]) -> list[dict]:
    known = {f["fingerprint"] for f in previous["findings"]}
    changes = compare_records(current["domain"], previous["records"], current["records"])
    changes += [_change("finding-new", f["url"], f"New problem: {f['title']} on {_place(f)}",
                        "alert" if f["severity"] in ("high", "critical") else "look")
                for f in current["findings"] if f["fingerprint"] not in known]
    changes += compare_hosts(previous["hosts"], current["hosts"])
    changes += compare_scripts(previous, current)
    changes += compare_certs(previous, current)
    changes += [_change("finding-fixed", f["url"], f"Fixed: {f['title']} on {_place(f)}", "good") for f in fixed]
    order = {"alert": 0, "look": 1, "good": 2, "note": 3}
    return sorted(changes, key=lambda c: order[c["level"]])


def _place(finding: dict) -> str:
    return finding["url"][6:].rstrip("/") if finding["url"].startswith("dns://") else finding["url"]
