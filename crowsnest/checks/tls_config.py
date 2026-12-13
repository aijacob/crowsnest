from __future__ import annotations

import asyncio
import os
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ..findings import Finding
from ..http import ScopedClient
from .base import Check

_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
_EXPIRY_WARN_DAYS = 14


def _parse_not_after(value: str) -> datetime | None:
    # OpenSSL format, e.g. "Jun  1 12:00:00 2027 GMT"
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def evaluate(
    url: str,
    version: str | None,
    cert: dict | None,
    cert_error: str | None,
    now: datetime,
) -> list[Finding]:
    """Pure evaluation of a TLS observation. Unit-tested without a live socket."""
    findings: list[Finding] = []
    if cert_error:
        findings.append(
            Finding(
                check_id="tls-config", title="Invalid TLS certificate", severity="high",
                url=url, evidence=f"Certificate verification failed: {cert_error}.",
                remediation="Install a valid certificate chain trusted by major roots.",
                key="cert-invalid",
            )
        )
    if version and version in _WEAK_PROTOCOLS:
        findings.append(
            Finding(
                check_id="tls-config", title=f"Weak TLS protocol {version}", severity="medium",
                url=url, evidence=f"Server negotiated {version}.",
                remediation="Disable TLS 1.1 and below; require TLS 1.2 or higher.",
                key="weak-proto",
            )
        )
    if cert:
        not_after = _parse_not_after(cert.get("notAfter", ""))
        if not_after:
            days = (not_after - now).days
            if days < 0:
                findings.append(
                    Finding(
                        check_id="tls-config", title="Expired TLS certificate", severity="high",
                        url=url, evidence=f"Certificate expired on {cert.get('notAfter')}.",
                        remediation="Renew the certificate immediately.", key="cert-expired",
                    )
                )
            elif days <= _EXPIRY_WARN_DAYS:
                findings.append(
                    Finding(
                        check_id="tls-config", title="TLS certificate expiring soon",
                        severity="low", url=url,
                        evidence=f"Certificate expires in {days} day(s) on {cert.get('notAfter')}.",
                        remediation="Renew and automate certificate rotation.", key="cert-expiring",
                    )
                )
    return findings


def _decode_cert_der(der: bytes) -> dict:
    """Decode a DER cert to the dict shape ssl.getpeercert() returns, so we can
    read notAfter even from an unverified connection (for reporting only)."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem)
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:  # pragma: no cover
            pass


def _inspect(host: str, port: int) -> tuple[str | None, dict | None, str | None]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                return ss.version(), ss.getpeercert(), None
    except ssl.SSLCertVerificationError as exc:
        cert_error = getattr(exc, "verify_message", None) or str(exc)
    except (ssl.SSLError, OSError) as exc:
        return None, None, str(exc)
    # Verification failed: reconnect unverified ONLY to read cert details for the report.
    unverified = ssl._create_unverified_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with unverified.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(True)
                cert = _decode_cert_der(der) if der else None
                return ss.version(), cert, cert_error
    except (ssl.SSLError, OSError):  # pragma: no cover
        return None, None, cert_error


class TlsConfigCheck(Check):
    """Inspects negotiated protocol and certificate validity/expiry via a single
    TLS handshake. Read-only transport inspection, no fingerprint spoofing."""

    id = "tls-config"
    title = "TLS configuration"
    mode = "active"

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            return []
        host, port = parts.hostname, parts.port or 443
        try:
            version, cert, cert_error = await asyncio.to_thread(_inspect, host, port)
        except Exception:  # pragma: no cover - network edge cases
            return []
        return evaluate(url, version, cert, cert_error, datetime.now(timezone.utc))
