"""Append-only audit trail.

Every request the scanner makes and every scan it starts is written as one JSON
line, so an operator can prove exactly what was touched and when. The log never
records request/response bodies or credentials.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditLog:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self.entries: list[dict[str, Any]] = []

    def _write(self, record: dict[str, Any]) -> None:
        record = {"ts": _now(), **record}
        with self._lock:
            self.entries.append(record)
            if self.path:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def scan_started(self, targets: list[str], scope_hosts: list[str]) -> None:
        self._write({"event": "scan_started", "targets": targets, "scope": scope_hosts})

    def scan_finished(self, finding_count: int) -> None:
        self._write({"event": "scan_finished", "findings": finding_count})

    def request(self, method: str, url: str, status: int | None, error: str | None = None) -> None:
        rec: dict[str, Any] = {"event": "request", "method": method, "url": url}
        if status is not None:
            rec["status"] = status
        if error:
            rec["error"] = error
        self._write(rec)

    def blocked(self, url: str, reason: str) -> None:
        self._write({"event": "blocked", "url": url, "reason": reason})
