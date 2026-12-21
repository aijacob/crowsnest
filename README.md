<div align="center">

<img src="https://raw.githubusercontent.com/aijacob/crowsnest/main/assets/banner.png" alt="crowsnest" width="760">

[![CI](https://github.com/aijacob/crowsnest/actions/workflows/ci.yml/badge.svg)](https://github.com/aijacob/crowsnest/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/crowsnest-scanner)](https://pypi.org/project/crowsnest-scanner/)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/aijacob/crowsnest/blob/main/LICENSE)

**A safe-by-design web security hygiene scanner.**
Checks the targets you are authorized to test and reports every finding with directly observed, reproducible evidence.

</div>

---

crowsnest is the lookout, not the cannon. It finds configuration and hygiene
weaknesses on web targets and backs every finding with the exact evidence a human
can reproduce in one request. It is deliberately **not** an exploitation framework
(see [SECURITY.md](https://github.com/aijacob/crowsnest/blob/main/SECURITY.md) for the non-goals).

## Why

Most "AI pentest" tools bolt payload generation and evasion onto a scanner, which
makes them powerful, dangerous, and prone to unverifiable, false-positive-heavy
output. crowsnest takes the opposite stance:

- **Verifiable evidence.** Every finding carries the observed values (header
  contents, status codes, redirect targets). No finding without proof.
- **Authorization first.** Deny-by-default scope, an explicit authorization flag,
  an append-only audit trail, and an SSRF guard that refuses internal addresses.
- **Defensive by construction.** The checks are the hygiene a site owner runs on
  their own property. No evasion, no exploits, no webshells.

## Install

```bash
pipx install crowsnest-scanner
# or
pip install crowsnest-scanner
```

The package is `crowsnest-scanner` on PyPI; the command it installs is `crowsnest`.
Python 3.9+. Runtime dependencies: `httpx`, `PyYAML`.

From source, for development:

```bash
git clone https://github.com/aijacob/crowsnest
cd crowsnest
pip install -e ".[dev]"
```

## Quickstart

```bash
crowsnest scan \
  --url https://example.com \
  --scope scope.yaml \
  --i-am-authorized \
  --formats json,sarif,html \
  --out report \
  --audit-log audit.jsonl
```

- `--scope` points at a deny-by-default allowlist (see [scope.example.yaml](https://github.com/aijacob/crowsnest/blob/main/scope.example.yaml)),
  or use `--scope-host example.com` for a one-off.
- `--i-am-authorized` is required and affirms you have written permission.
- Exit code is non-zero when any medium-or-higher finding is present, so it slots
  into CI.
- A full, repeatable scan can live in one profile: `crowsnest scan --config scan.yaml`
  (see [scan.example.yaml](https://github.com/aijacob/crowsnest/blob/main/scan.example.yaml)).

Run `crowsnest checks` to list every available check.

## Checks

| ID | Looks for | Mode |
|----|-----------|------|
| `security-headers` | Missing HSTS, CSP, X-Content-Type-Options, Referrer-Policy, clickjacking defense; CSP connect-src open to any host | passive |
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
| `inline-active-content` | Uploaded SVG, HTML or XML served inline without a sandbox or attachment disposition | passive |
| `url-text-reflection` | Message parameters (`?error=`, `?message=`) shown back on the page, using a harmless marker | active |
| `exposed-token` | Telegram bot tokens in pages, scripts or error output (shown masked) | passive |

Active checks send only benign, read-only probes. For vulnerability classes that
offensive scanners *exploit* (e.g. open redirect), crowsnest *detects* the risk
with a non-destructive observation and never weaponizes it.

## Reports and workflow

- **Formats:** `--formats json,sarif,html,csv,junit`. SARIF drops into GitHub code
  scanning; JUnit into CI test reporting; HTML is a self-contained report.
- **Compliance mapping:** every finding is tagged with the PCI-DSS v4.0,
  ISO 27001:2022, and SOC 2 controls it evidences (in JSON, SARIF, and HTML).
- **Scan diff:** `crowsnest diff baseline.json current.json` reports new / fixed /
  unchanged findings by fingerprint.
- **Retest-new:** `crowsnest scan ... --retest-new baseline.json` keeps only
  findings new since the baseline, as a CI gate.

## More capabilities

- **OpenAPI/Swagger ingest:** `--openapi api.json` expands a spec's paths into
  targets (templates like `/users/{id}` get a safe placeholder).
- **Authenticated scanning:** `--header "Authorization: Bearer <token>"` (repeatable)
  or an `auth:` config block, to scan behind a login.
- **CVE enrichment:** `--cve` maps disclosed version banners to known CVEs from a
  local seed dataset. Informational and clearly labelled; never fetches or runs
  exploits.
- **AI remediation (opt-in):** `--explain` turns each finding into clearer
  remediation guidance via a pluggable provider (OpenAI-compatible or Ollama; a
  deterministic offline stub by default). Remediation only, never payloads.
- **Notifications:** a `notify:` config block sends a summary to Slack, Discord,
  or email on completion.
- **Static mobile analysis:** `crowsnest mobile app.apk` (or `.ipa`, an
  `Info.plist`, or a directory) flags debuggable builds, iOS ATS disabled,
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
           findings.dedupe() ─► report.render() ─► json / sarif / html / csv / junit
```

Adding a check: subclass `crowsnest.checks.base.Check`, implement `analyze`
(passive) or `probe` (active), return `Finding`s with real evidence, and register
it in `crowsnest/checks/__init__.py`.

## Tests

```bash
pytest
```

The suite runs fully offline: scope logic, the SSRF guard, checks against
synthetic responses, fingerprint/dedupe, every report format, diff, and the
installment-2 modules. CI runs it on Python 3.9 through 3.13.

## Safety

crowsnest is for authorized testing only. It enforces a deny-by-default scope and
an explicit authorization affirmation, and it ships none of the offensive tooling
listed in [SECURITY.md](https://github.com/aijacob/crowsnest/blob/main/SECURITY.md).

## License

MIT. See [LICENSE](https://github.com/aijacob/crowsnest/blob/main/LICENSE).
