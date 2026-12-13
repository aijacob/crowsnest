# crowsnest

[![CI](https://github.com/aijacob/crowsnest/actions/workflows/ci.yml/badge.svg)](https://github.com/aijacob/crowsnest/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A safe-by-design web security hygiene scanner. It checks targets you are
authorized to test for configuration weaknesses, and reports every finding with
directly observed, reproducible evidence. It is **not** an exploitation framework
(see [SECURITY.md](SECURITY.md) for the deliberate non-goals).

## Why

Most "AI pentest" tools bolt payload generation and evasion onto a scanner, which
makes them powerful and dangerous in equal measure, and prone to unverifiable,
false-positive-heavy output. crowsnest takes the opposite stance:

- **Verifiable evidence.** Every finding carries the exact observed values
  (header contents, status codes, redirect targets). No finding without proof.
- **Authorization first.** Deny-by-default scope, explicit authorization flag,
  append-only audit trail, and an SSRF guard that refuses internal addresses.
- **Defensive by construction.** The check set is the hygiene a site owner runs
  on their own property. No evasion, no exploits, no webshells.

## Install

```bash
pip install -e ".[dev]"
```

Requires Python 3.9+. Runtime deps: `httpx`, `PyYAML`.

## Usage

```bash
crowsnest scan \
  --url https://example.com \
  --scope scope.yaml \
  --i-am-authorized \
  --formats json,sarif \
  --out report \
  --audit-log audit.jsonl
```

- `--scope` points at a deny-by-default allowlist ([scope.example.yaml](scope.example.yaml)),
  or use `--scope-host example.com` for a one-off.
- `--i-am-authorized` is required and affirms you have written permission.
- Exit code is non-zero when any medium-or-higher finding is present, so it
  slots into CI.

## Checks

Run `crowsnest checks` to list them.

| ID | Looks for | Mode |
|----|-----------|------|
| `security-headers` | Missing HSTS, CSP, X-Content-Type-Options, Referrer-Policy, clickjacking defense | passive |
| `cookie-security` | Set-Cookie missing Secure / HttpOnly / SameSite | passive |
| `cors-reflection` | Origin reflected with credentials allowed | active |
| `https-redirect` | Plaintext HTTP not redirected to HTTPS | active |
| `tls-config` | Weak TLS protocol, expired / invalid / soon-expiring certificate | active |
| `mixed-content` | HTTPS page loading plaintext subresources | passive |
| `subresource-integrity` | Cross-origin script/stylesheet without SRI | passive |
| `directory-listing` | Auto-generated directory index exposed | passive |
| `cache-control` | Cookie-bearing response that shared caches may store | passive |
| `open-redirect` | Redirect parameter that bounces to an external origin | active |
| `info-disclosure` | Software versions leaked in response headers | passive |

Active checks send only benign, read-only probes. For vulnerability classes that
offensive scanners *exploit* (e.g. open redirect), crowsnest *detects* the risk
with a non-destructive observation and never weaponizes it.

## Reports and workflow

- **Formats:** `--formats json,sarif,html,csv,junit`. SARIF drops into GitHub code
  scanning; JUnit into CI test reporting; HTML is a self-contained report.
- **Compliance mapping:** every finding is tagged with the PCI-DSS v4.0,
  ISO 27001:2022, and SOC 2 controls it evidences (shown in JSON, SARIF, HTML).
- **Scan diff:** `crowsnest diff baseline.json current.json` reports new / fixed /
  unchanged findings by fingerprint.
- **Retest-new:** `crowsnest scan ... --retest-new baseline.json` keeps only
  findings that are new since the baseline (useful as a CI gate).
- **Profiles:** put scope, scanner settings, enabled checks, and output formats in
  one file and run `crowsnest scan --config scan.yaml` (see `scan.example.yaml`).

## More capabilities (v0.3)

- **OpenAPI/Swagger ingest:** `crowsnest scan --openapi api.json ...` expands a
  spec's paths into targets (templates like `/users/{id}` get a safe placeholder).
- **Authenticated scanning:** `--header "Authorization: Bearer <token>"` (repeatable),
  or an `auth:` block in the config, to scan behind a login.
- **CVE enrichment:** `--cve` maps disclosed version banners (e.g. `nginx/1.20.0`)
  to known CVEs from a local seed dataset. Informational and clearly labelled;
  refresh the dataset from a real NVD/OSV export. Never fetches or runs exploits.
- **AI remediation (opt-in):** `--explain` turns each finding into clearer
  remediation guidance via a pluggable provider (OpenAI-compatible or Ollama; a
  deterministic offline stub by default). The prompt is remediation-only, never
  payload or exploit generation.
- **Notifications:** a `notify:` config block sends a scan summary to Slack,
  Discord, or email on completion.
- **Static mobile analysis:** `crowsnest mobile app.apk` (or `.ipa`, an
  `Info.plist`, or a directory) flags debuggable builds, iOS ATS-disabled,
  cleartext endpoints, and hardcoded secrets. Read-only; no Frida, no runtime
  hooking, no pinning bypass.

## Architecture

```
cli.py ─► engine.py ─► ScopedClient (http.py) ─► target
                │            │
                │            └─ scope.check() on every request + hop  (scope.py)
                │            └─ audit.request()                        (audit.py)
                ├─ passive checks: analyze(response)
                └─ active checks:  probe(client, url)
           findings.dedupe() ─► report.render() ─► json / sarif
```

Adding a check: subclass `crowsnest.checks.base.Check`, implement `analyze`
(passive) or `probe` (active), return `Finding`s with real evidence, and register
it in `crowsnest/checks/__init__.py`.

## Tests

```bash
pytest
```

The suite runs fully offline (scope logic, SSRF guard, checks against synthetic
responses, fingerprint/dedupe, JSON and SARIF output).

## License

MIT.
