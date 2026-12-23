"""Scope enforcement: deny-by-default authorization gate.

Nothing is scanned unless its host is explicitly in scope. On top of the
allowlist, we refuse to touch private, loopback, link-local, or cloud-metadata
addresses unless the operator explicitly opts in. This protects the operator
from pointing the tool at internal infrastructure by mistake, and protects the
tool itself from being steered into an SSRF via a redirect to 169.254.169.254.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlparse


class ScopeError(Exception):
    """Raised when a URL is outside the authorized scope."""


@dataclass
class Scope:
    hosts: set[str] = field(default_factory=set)
    allow_private: bool = False
    # Held as a plain instance callable (not a staticmethod) so tests can swap it
    # and so it works identically across Python versions.
    resolver: Callable = field(default_factory=lambda: socket.getaddrinfo)

    @classmethod
    def from_dict(cls, data: dict) -> "Scope":
        hosts = {h.strip().lower() for h in data.get("hosts", []) if h.strip()}
        return cls(hosts=hosts, allow_private=bool(data.get("allow_private", False)))

    def _host_in_allowlist(self, host: str) -> bool:
        host = host.lower()
        for entry in self.hosts:
            if entry.startswith("*."):
                # wildcard matches subdomains but not the bare apex
                if host.endswith(entry[1:]):
                    return True
            elif host == entry:
                return True
        return False

    def _resolve_ips(self, host: str) -> list[str]:
        try:
            infos = self.resolver(host, None)
        except socket.gaierror as exc:
            raise ScopeError(f"cannot resolve host: {host}") from exc
        return [info[4][0] for info in infos]

    def _ip_is_blocked(self, ip: str) -> bool:
        if self.allow_private:
            return False
        addr = ipaddress.ip_address(ip.split("%")[0])
        mapped = getattr(addr, "ipv4_mapped", None)  # ::ffff:127.0.0.1 is 127.0.0.1
        addr = mapped or addr
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local  # covers 169.254.0.0/16 incl. cloud metadata
            or addr.is_reserved
            or addr.is_multicast
            or addr.is_unspecified
            or not addr.is_global  # e.g. 100.64.0.0/10, carrier-grade NAT
        )

    def safe_ips(self, host: str) -> list[str]:
        """Addresses for `host`, refusing the host if any of them is blocked.

        Connections are made to the addresses returned here rather than resolving
        the name a second time, so DNS cannot answer differently in between."""
        ips = self._resolve_ips(host)
        for ip in ips:
            if self._ip_is_blocked(ip):
                raise ScopeError(
                    f"{host} resolves to blocked address {ip} "
                    f"(set allow_private: true in scope to override)"
                )
        return ips

    def check(self, url: str) -> None:
        """Raise ScopeError unless `url` is authorized. Call before every request."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ScopeError(f"unsupported scheme: {parsed.scheme!r}")
        host = parsed.hostname
        if not host:
            raise ScopeError(f"no host in url: {url!r}")
        if not self._host_in_allowlist(host):
            raise ScopeError(f"host not in authorized scope: {host}")
        self.safe_ips(host)

    def allows(self, url: str) -> bool:
        try:
            self.check(url)
            return True
        except ScopeError:
            return False
