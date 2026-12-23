"""Prove control of a domain before any site is contacted.

`crowsnest verify` prints a TXT record to publish. The value is an HMAC of the
domain under a key that stays on this machine, so a record someone else published
for their own copy of crowsnest does not let you scan their domain.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

LABEL = "_crowsnest"
PREFIX = "crowsnest-verify="
ENV_KEY = "CROWSNEST_VERIFY_KEY"


def key_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.environ.get("APPDATA")
    return (Path(base) if base else Path.home() / ".config") / "crowsnest" / "verify.key"


def load_key(path: Path | None = None) -> str:
    """The key from the environment (for CI), or this machine's own, made on first use."""
    from_env = os.environ.get(ENV_KEY, "").strip()
    if from_env:
        if len(from_env) < 32:
            raise ValueError(f"{ENV_KEY} is too short. Copy it from {key_path()}.")
        return from_env
    path = path or key_path()
    try:
        existing = path.read_text(encoding="utf-8").strip()
        if len(existing) >= 32:
            return existing
    except FileNotFoundError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    fresh = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(fresh + "\n")
    return fresh


def token(domain: str, key: str) -> str:
    return PREFIX + hmac.new(key.encode(), domain.encode(), hashlib.sha256).hexdigest()[:40]


async def verified_by(resolver, domain: str, key: str) -> str | None:
    """The domain whose record proves control: this one, or a parent of it."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        answer = await resolver.query(f"{LABEL}.{name}", "TXT")
        expected = token(name, key)
        if any(hmac.compare_digest(r.strip().encode(), expected.encode()) for r in answer.records):
            return name
    return None
