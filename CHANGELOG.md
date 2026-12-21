# Changelog

All notable changes to crowsnest are documented here.

## [0.4.0]

Checks drawn from a full security review of a production support desk.

### Added
- **`inline-active-content`** (passive): uploaded SVG, HTML or XML served inline
  with no `Content-Disposition: attachment` and no sandboxing CSP. The evidence
  notes when the type carries parameters or mixed case, the quirk that slips past
  servers comparing `image/svg+xml` as an exact string.
- **`url-text-reflection`** (active): sets message parameters already in the URL
  (`error`, `message`, `sso_error`, `error_description` and similar) to a harmless
  marker and reports when the page shows it, so a link can't put an attacker's
  words on a sign-in page. Nothing else is sent.
- **`exposed-token`** (passive): Telegram bot tokens in pages, scripts or error
  output, which leak when HTTP client errors print the request URL. Evidence is masked.
- `security-headers` now reports a CSP whose `connect-src` (or `default-src`)
  allows `*`, `ws:`, `wss:`, `http:` or `https:`.
- Compliance mappings for the new checks.

## [0.3.1]

### Changed
- Published to PyPI as **`crowsnest-scanner`** (the `crowsnest` name on PyPI
  belongs to an unrelated project). The import package and the `crowsnest`
  command are unchanged: `pipx install crowsnest-scanner`.
- Release workflow publishes to PyPI through Trusted Publishing (OIDC, no
  stored API tokens) whenever a GitHub release is published.
- Package metadata: classifiers and project links.

## [0.3.0]

### Added
- **OpenAPI/Swagger ingest** — expand a spec's paths into scan targets (`--openapi`).
- **Authenticated scanning** — send auth headers/cookies via `--header` or an
  `auth:` config block.
- **CVE enrichment** (`--cve`) — informational mapping of disclosed version
  banners to known CVEs from a local seed dataset (no exploit fetching/running).
- **AI remediation layer** (`--explain`, opt-in) — remediation-only guidance via a
  pluggable provider abstraction (OpenAI-compatible / Ollama / offline stub).
- **Notifications** — Slack / Discord / email scan-summary dispatch via `notify:`.
- **Static mobile analysis** — `crowsnest mobile` for APK/IPA/plist/dir: debuggable
  builds, iOS ATS, cleartext endpoints, hardcoded secrets. Read-only, no runtime
  hooking or pinning bypass.
- Compliance mappings extended to the new finding types.

## [0.2.0]

### Added
- Six checks: TLS/certificate config, mixed content, subresource integrity,
  directory listing, cache-control, open-redirect detection.
- Report formats: HTML, CSV, JUnit (alongside JSON and SARIF).
- Compliance mapping (PCI-DSS v4.0, ISO 27001:2022, SOC 2).
- Scan diff and retest-new; config profiles; `checks` command.

## [0.1.0]

### Added
- Async, scope-enforcing engine with deny-by-default authorization, SSRF guard,
  per-hop redirect re-authorization, rate limiting, and an append-only audit trail.
- Five checks: security headers, cookie flags, CORS reflection, HTTPS redirect,
  version-banner disclosure.
- JSON and SARIF reporters with verifiable evidence; finding dedupe.
