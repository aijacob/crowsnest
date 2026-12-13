"""Optional AI remediation layer.

STRICTLY defensive: the AI is used only to turn a finding into clearer
remediation guidance for a defender. It is never used to generate attack
payloads, exploits, or evasion. The prompt is fixed and remediation-only.

Providers implement `generate(prompt) -> str`. A FakeProvider is included for
tests and offline use. Real providers (OpenAI-compatible, Ollama) are thin and
read their key from an environment variable; nothing runs unless explicitly
enabled.
"""

from __future__ import annotations

import json
import os
from typing import Protocol

from .findings import Finding

_SYSTEM = (
    "You are a defensive application-security assistant. Given a web security "
    "finding, explain the risk briefly and give concrete remediation steps for a "
    "developer. Do NOT provide exploit code, payloads, or ways to attack the system. "
    "Remediation guidance only."
)


class Provider(Protocol):
    def generate(self, prompt: str) -> str: ...


class FakeProvider:
    """Deterministic provider for tests/offline: echoes a templated remediation."""

    def generate(self, prompt: str) -> str:
        return "Remediation: apply the control described and re-test. (offline stub)"


class OpenAICompatibleProvider:
    """Minimal OpenAI-compatible chat client. Reads key from `api_key_env`."""

    def __init__(self, model: str, api_key_env: str = "OPENAI_API_KEY",
                 base_url: str = "https://api.openai.com/v1"):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = os.environ.get(api_key_env, "")

    def generate(self, prompt: str) -> str:  # pragma: no cover - network
        import httpx

        if not self.api_key:
            raise RuntimeError("API key not set in the configured environment variable")
        resp = httpx.post(
            f"{self.base_url}/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}"},
            json={
                "model": self.model,
                "messages": [
                    {"role": "system", "content": _SYSTEM},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.2,
            },
            timeout=30,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"].strip()


def _prompt_for(f: Finding) -> str:
    return json.dumps(
        {"title": f.title, "severity": f.severity, "evidence": f.evidence,
         "current_remediation": f.remediation},
        ensure_ascii=False,
    )


def explain_findings(provider: Provider, findings: list[Finding], min_severity: str = "low") -> dict[str, str]:
    """Return {fingerprint: remediation_text} for findings at/above min_severity."""
    from .findings import SEVERITIES

    floor = SEVERITIES.index(min_severity)
    out: dict[str, str] = {}
    for f in findings:
        if SEVERITIES.index(f.severity) < floor:
            continue
        try:
            out[f.fingerprint] = provider.generate(_prompt_for(f))
        except Exception as exc:  # pragma: no cover - provider errors
            out[f.fingerprint] = f"(ai remediation unavailable: {type(exc).__name__})"
    return out
