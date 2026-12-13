"""OpenAPI / Swagger ingest.

Reads an OpenAPI (v3) or Swagger (v2) spec and expands it into a list of target
URLs for scanning. Path templates like /users/{id} get a benign placeholder.
Everything produced still passes through scope enforcement at scan time.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urljoin

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

_TEMPLATE_RE = re.compile(r"\{[^/}]+\}")


def _load(text: str) -> dict:
    text = text.strip()
    if text.startswith("{"):
        return json.loads(text)
    if yaml is None:  # pragma: no cover
        raise ValueError("PyYAML is required to read a YAML OpenAPI spec")
    return yaml.safe_load(text)


def _base_urls(spec: dict, override: str | None) -> list[str]:
    if override:
        return [override.rstrip("/") + "/"]
    # OpenAPI v3
    servers = spec.get("servers")
    if isinstance(servers, list) and servers:
        return [str(s.get("url", "")).rstrip("/") + "/" for s in servers if s.get("url")]
    # Swagger v2
    host = spec.get("host")
    if host:
        scheme = (spec.get("schemes") or ["https"])[0]
        base_path = spec.get("basePath", "/")
        return [f"{scheme}://{host}{base_path}".rstrip("/") + "/"]
    return []


def expand_targets(spec: dict, base_url: str | None = None, placeholder: str = "1") -> list[str]:
    bases = _base_urls(spec, base_url)
    if not bases:
        raise ValueError("no server/base URL in spec; pass base_url explicitly")
    paths = spec.get("paths") or {}
    urls: list[str] = []
    seen: set[str] = set()
    for raw_path in paths:
        path = _TEMPLATE_RE.sub(placeholder, str(raw_path)).lstrip("/")
        for base in bases:
            url = urljoin(base, path)
            if url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


def expand_from_text(text: str, base_url: str | None = None) -> list[str]:
    return expand_targets(_load(text), base_url)


def expand_from_file(path: str | Path, base_url: str | None = None) -> list[str]:
    return expand_from_text(Path(path).read_text(encoding="utf-8"), base_url)
