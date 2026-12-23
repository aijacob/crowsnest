"""Hostname handling. Everything read from outside goes through `clean`."""

from __future__ import annotations

import ipaddress
import re

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_CANDIDATE = re.compile(r"[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9])?", re.IGNORECASE)


class DomainError(ValueError):
    """The text given is not a domain that can be watched."""


def clean(name: str) -> str | None:
    """Lowercase, drop a wildcard label and trailing dot, convert IDNs. None if invalid."""
    if not isinstance(name, str):
        return None
    name = name.strip().lower().rstrip(".")
    while name.startswith("*."):
        name = name[2:]
    if not name or len(name) > 253:
        return None
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    labels = name.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        return None
    if labels[-1].isdigit():  # an IPv4 address, not a name
        return None
    return name


def parse_domain(text: str) -> str:
    """Turn what a person typed (`Example.com`, `https://example.com/x`) into a domain."""
    raw = (text or "").strip()
    raw = re.sub(r"^[a-z][a-z0-9+.-]*://", "", raw, flags=re.IGNORECASE)
    raw = raw.split("/")[0].split("?")[0].rsplit("@", 1)[-1]
    raw = re.sub(r":\d+$", "", raw)
    name = clean(raw)
    if not name:
        raise DomainError(f"not a domain name: {text!r}")
    return name


def in_domain(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def extract(text: str, domain: str) -> set[str]:
    """Every valid name inside `domain` mentioned in a piece of text."""
    found: set[str] = set()
    if not text or domain not in text.lower():
        return found
    # Undo the escaping that hides hostnames in JavaScript and URLs.
    text = text.replace("\\/", "/").replace("%2F", " ").replace("%2f", " ")
    text = text.replace("\\u002F", "/").replace("\\u002f", "/").replace("\\n", " ")
    for match in _CANDIDATE.finditer(text):
        name = clean(match.group(0))
        if name and in_domain(name, domain):
            found.add(name)
    return found


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


def parents(name: str, stop: str) -> list[str]:
    """`a.b.example.com`, stop `example.com` -> [`b.example.com`, `example.com`]."""
    out = []
    while name != stop and "." in name:
        name = name.split(".", 1)[1]
        out.append(name)
    return out
