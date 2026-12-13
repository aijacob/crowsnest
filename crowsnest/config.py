"""Scope and scan-profile loading. YAML if available, otherwise JSON.

A scan profile is an optional single file that carries scope plus scanner
settings and the enabled check list, so a repeatable scan is one `--config` away.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .scope import Scope

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None


def _load(path: str | Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(text) if yaml is not None else json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping at the top level")
    return data or {}


def load_scope(path: str | Path) -> Scope:
    return Scope.from_dict(_load(path))


@dataclass
class ScanConfig:
    scope: Scope
    targets: list[str] = field(default_factory=list)
    checks: list[str] | None = None
    concurrency: int = 8
    rate: float = 5.0
    formats: list[str] = field(default_factory=lambda: ["json"])
    audit_log: str | None = None
    auth_headers: dict = field(default_factory=dict)
    auth_cookies: dict = field(default_factory=dict)
    openapi: dict = field(default_factory=dict)
    cve_enabled: bool = False
    ai: dict = field(default_factory=dict)
    notify: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "ScanConfig":
        data = _load(path)
        scope = Scope.from_dict(data.get("scope", {}))
        scanner = data.get("scanner", {})
        reporting = data.get("reporting", {})
        auth = data.get("auth", {})
        return cls(
            scope=scope,
            targets=list(data.get("targets", [])),
            checks=data.get("enabled_checks") or None,
            concurrency=int(scanner.get("concurrency", 8)),
            rate=float(scanner.get("rate", 5.0)),
            formats=list(reporting.get("formats", ["json"])),
            audit_log=reporting.get("audit_log"),
            auth_headers=dict(auth.get("headers", {})),
            auth_cookies=dict(auth.get("cookies", {})),
            openapi=dict(data.get("openapi", {})),
            cve_enabled=bool(data.get("cve", {}).get("enabled", False)),
            ai=dict(data.get("ai", {})),
            notify=dict(data.get("notify", {})),
        )
