"""Scan-completion notifications: Slack, Discord, email.

Builds a concise summary and sends it to the configured channels. Sending is
opt-in and only happens when a webhook/SMTP target is provided. The payload
builder is pure and testable; transport is separated so a dry run sends nothing.
"""

from __future__ import annotations

import smtplib
from email.message import EmailMessage

from .engine import ScanResult
from .findings import SEVERITIES


def build_summary(result: ScanResult) -> str:
    counts = {s: 0 for s in SEVERITIES}
    for f in result.findings:
        counts[f.severity] += 1
    parts = [f"{s}: {counts[s]}" for s in reversed(SEVERITIES) if counts[s]]
    headline = ", ".join(parts) or "no findings"
    top = sorted(
        result.findings,
        key=lambda f: -SEVERITIES.index(f.severity),
    )[:5]
    lines = [
        f"crowsnest scan complete for {', '.join(result.targets)}",
        f"{len(result.findings)} finding(s) — {headline}",
    ]
    if top:
        lines.append("Top findings:")
        lines += [f"  [{f.severity}] {f.title} @ {f.url}" for f in top]
    return "\n".join(lines)


def send_webhook(url: str, text: str, *, style: str = "slack", transport=None) -> int:
    """Post to a Slack or Discord incoming webhook. Returns HTTP status.
    `transport(url, json)` can be injected for testing."""
    payload = {"text": text} if style == "slack" else {"content": text}
    if transport is not None:
        return transport(url, payload)
    import httpx  # pragma: no cover

    return httpx.post(url, json=payload, timeout=15).status_code  # pragma: no cover


def send_email(summary: str, *, smtp_host: str, smtp_port: int, sender: str,
               recipients: list[str], username: str = "", password: str = "",
               use_tls: bool = True, transport=None) -> None:
    msg = EmailMessage()
    msg["Subject"] = "crowsnest scan results"
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(summary)
    if transport is not None:
        transport(msg)
        return
    with smtplib.SMTP(smtp_host, smtp_port, timeout=30) as s:  # pragma: no cover
        if use_tls:
            s.starttls()
        if username:
            s.login(username, password)
        s.send_message(msg)


def dispatch(result: ScanResult, config: dict, transport=None) -> list[str]:
    """Send to every channel present in `config`. Returns a log of what was sent."""
    summary = build_summary(result)
    sent: list[str] = []
    if config.get("slack_webhook"):
        send_webhook(config["slack_webhook"], summary, style="slack", transport=transport)
        sent.append("slack")
    if config.get("discord_webhook"):
        send_webhook(config["discord_webhook"], summary, style="discord", transport=transport)
        sent.append("discord")
    if config.get("email"):
        send_email(summary, transport=transport, **config["email"])
        sent.append("email")
    return sent
