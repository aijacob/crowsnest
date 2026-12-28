# Changelog

All notable changes to crowsnest are documented here.

## [0.7.0] - 2026-12-29

The first release since 0.4.0. It also brings everything listed under 0.5.0 and 0.6.0, which were written
down but never published.

### Added
- **What a live site shows of the 111 production topics** that `preflight production` goes through in the code:
  - `cache-control`: a login cookie that a CDN already serves from its cache, or may, and signed-in pages marked as
    public. That is how one customer sees another customer's account.
  - `exposed-panel`: Prometheus, public metrics, the Go profiler, Bull Board, Celery Flower, Laravel Horizon and
    Telescope, Traefik, Consul, and health checks that give away settings.
  - `delivery`: HTTP/2 off, uncompressed pages, and files fetched again on every visit. Informational only.
  - `dns-redundancy` and `origin-exposed` in `watch`: a single name server, and names that point straight at the
    server behind your CDN.
  It never opens addresses that may start something, such as cron routes, and never sends bursts to test rate limits.
- **`crowsnest fix`:** turns a JSON report into settings to paste into nginx, Apache, Caddy, Cloudflare, Netlify
  or Vercel. The nginx and Apache output was applied to real servers: every finding it covers was gone on the
  next scan. The Content-Security-Policy starts in report-only mode, so it cannot take a site down.
- **`third-party-script`:** scripts from hosts that served malware in the polyfill.io campaign, and scripts from
  names that no longer exist, which anyone could register.
- **Script watch:** `watch` remembers which outside companies run scripts on your pages and reports new ones,
  loudest on pages with a password field. Reports list them all.
- **`end-of-support`:** PHP, nginx, Apache, OpenSSL and Python versions that no longer get security fixes. Copies
  packaged by a Linux distribution are a note, since those are patched under the same number.
- **`--cve` is live:** OSV for libraries loaded from a CDN, NVD for server versions, with the version to upgrade to
  and flaws attackers use first. It used to know 7 CVEs.
- **`--accept`:** leave out risks you accept for now. A reason and an end date are required.
- `scan --pages` and `scan --fail-on`. The Action takes `cve` and `accept`.
- `exposed-secret` knows 22 more key formats, and database addresses that contain a password.
- **`exposed-mcp`:** finds MCP servers (tools for AI agents) that answer without a login. It sends the one
  greeting every MCP client sends first, and never lists or calls a tool. Checked against real servers built
  with versions 1 and 2 of the Python SDK. Skipped when the scan itself is signed in.
- **`exposed-panel`:** self-hosted AI services open to the internet: Ollama, vLLM and similar model servers,
  Jupyter, ComfyUI, and the Qdrant, Chroma and Weaviate vector databases.
- **`exposed-files`:** settings of AI agents and MCP tools, stored Git and Docker logins, and Terraform state.
- **`host-cve`** puts flaws on CISA's Known Exploited Vulnerabilities list first and rates them medium. The list
  is downloaded only when a host has a CVE on record, nothing about your domain is sent, and an outage keeps
  what the last run knew. `--cve` marks the same flaws in its local data.

### Fixed
- **Old TLS was never reported.** The check read the version of a normal connection, which is always the newest
  one. TLS 1.1 and 1.0 are now offered on their own.
- **CORS** was tried with one foreign origin. `null` and names that only start or end like yours are tried too.
- **Cookies:** a cookie named `__Secure-...` counted as having the Secure flag. Attributes are now read one by one.
  Cookies a script has to read, such as anti-CSRF tokens, are no longer asked for HttpOnly, and deleting a
  cookie is not a finding.
- **Content-Security-Policy:** a policy that lets any script run is reported instead of passing. HSTS, nosniff
  and Referrer-Policy values that do nothing are reported too.
- Fewer false alarms: ordinary links to `http://` sites are not mixed content, preconnect and canonical links and
  Google Fonts are not asked for an integrity hash, an article that mentions "Index of /" is not a directory
  listing, and a page under `/media/` is not an upload.
- One check failing on an odd page no longer ends the whole scan.
- A site that answers with an error page is named, so a blocked scan does not read as a clean one. A scan that
  could look at nothing exits with 2.
- Pages full of unclosed tags are read in linear time.

### Release
- A test keeps the version the same in the package, the changelog and the README, and publishing stops when the
  release tag does not match it.

## [0.6.0]

Deeper defensive coverage for `watch` and `discover`, all still single honest requests
or passive lookups. No exploitation, brute-forcing or evasion was added, by design.

### Added
- **Email and DNS hygiene:** MTA-STS, TLS-RPT and DKIM selector discovery, alongside the
  existing SPF and DMARC checks. Reported only for domains that actually handle mail.
- **`exposed-panel`:** detects management and database interfaces reachable from the
  internet (Elasticsearch, Solr, Adminer, phpMyAdmin, Spring actuator, WordPress user
  list). GET only; never submits a credential.
- **`api-exposure`:** public Swagger/OpenAPI documentation, and GraphQL introspection
  left enabled (one standard read-only introspection query, nothing else).
- **Certificate transparency watch:** `watch` reads CT logs each run and reports newly
  issued certificates, loudest when one covers a host not in your inventory. An outage
  pauses the alerts instead of faking a quiet result.
- **Lookalike domains** (`--lookalikes`): finds registered domains that impersonate
  yours by omitted, swapped or substituted characters and alternate endings.
- **Nuclei import** (`--import-nuclei`): folds a Nuclei `-jsonl` scan's findings in as
  unconfirmed, the same way BBOT results are imported.
- **Email alerts:** an SMTP channel (`CROWSNEST_SMTP_HOST` plus `CROWSNEST_EMAIL_TO`)
  alongside the Slack and Discord webhooks.
- More exposed-file signatures: docker-compose, CI config, private SSH keys, VS Code
  deploy credentials.

### Security
- The GraphQL and panel probes are read-only by construction (see SECURITY.md).
- The API-exposure probe no longer posts to a generic `/query` path, only well-known
  GraphQL mounts, so a request never lands on an unrelated endpoint.

### Fixed
- Certificate identity is derived from the issuer and serial, never crt.sh's per-log-entry
  id, so the same certificate no longer looks new on every run.
- A transient empty response from crt.sh is retried and only then accepted, so a hiccup
  cannot wipe the certificate baseline and flag every certificate as new next run.
- An incomplete lookalike scan reports what it found but never declares a previously seen
  lookalike gone, matching how findings and hosts already handle flaky lookups.

## [0.5.0]

Attack surface monitoring for domains you own.

### Added
- **`crowsnest watch`**: finds a domain's hosts, checks them, and reports what changed
  since the last run. Sites are contacted only after a DNS record proves ownership
  (`crowsnest verify`).
- **`crowsnest discover`**: hosts and DNS posture from public records, contacting
  nothing. Nine sources need no key; five more work with one.
- DNS and registration findings: dangling records, claimable subdomains, SPF, DMARC,
  domain expiry, transfer lock, CAA, DNSSEC, exposed services, internal addresses,
  open test sites.
- Checks: `exposed-files`, `exposed-secret`, `js-library`, `security-txt`. These also
  run in `crowsnest scan`.
- HTML and Markdown reports in plain English, grouped by problem and ordered by what
  to fix first. JSON, SARIF, CSV and JUnit work too.
- BBOT results can be imported with `--import-bbot`.
- GitHub Action (`action.yml`) for scheduled runs, with Slack and Discord alerts.

### Security
- Requests connect only to addresses that passed the scope check, which closes a DNS
  rebinding gap. Carrier-grade NAT and IPv4-mapped IPv6 addresses are now refused.
- Response bodies are capped at 5 MB after decompression.
- CSV reports neutralize spreadsheet formulas in text taken from the target.

### Fixed
- `tls-config` no longer reports an invalid certificate when the port is simply closed,
  and now reports a bad certificate even when it stops the page from loading.
- JUnit reports stay valid XML when evidence contains quotes or control characters.
- The User-Agent carries the real version.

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
