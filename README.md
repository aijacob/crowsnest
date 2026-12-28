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
- Exit code is 1 when any medium-or-higher finding is present, so it slots into CI
  (`--fail-on` changes the level).
- A full, repeatable scan can live in one profile: `crowsnest scan --config scan.yaml`
  (see [scan.example.yaml](https://github.com/aijacob/crowsnest/blob/main/scan.example.yaml)).

Run `crowsnest checks` to list every available check.

## Watch a domain you own

`crowsnest watch` finds every public host a domain has, checks them, and tells you
what changed since last time.

<img src="https://raw.githubusercontent.com/aijacob/crowsnest/main/assets/report.png" alt="A crowsnest report for a sample domain: what changed since the last run, then the problems to fix first" width="760">

```bash
crowsnest discover example.com     # public records only, contacts nothing
crowsnest verify example.com       # prints a TXT record that proves you control it
crowsnest watch example.com --formats html --out report
```

**Discovery** reads certificate logs, DNS records and other public indexes, and
feeds every new name back in. After ownership is proven it also reads your pages,
scripts, certificates and robots.txt for hosts nobody has listed. Only names
inside your domain are followed, and hosts and pages are capped, so a run always
ends.

**Ownership comes first.** No site is contacted until a DNS record proves you
control the domain. The record is tied to a key on your machine, so someone else's
record doesn't let you scan their domain. Hosts that run on another company's
platform, such as a Shopify store, get one ordinary page view and no probes.

**Changes you can trust.** The first run is the baseline. After that you hear about
new hosts, new and fixed problems, changed name servers and mail records, and hosts
that moved to another network. An outage is never reported as a fix or a removal:
a finding is closed only when its check ran again and came back clean, and a name
counts as gone only when two DNS resolvers agree.

Beyond the site checks below, it reports:

| ID | Looks for |
|----|-----------|
| `dangling-dns` | Records pointing at names that no longer exist |
| `subdomain-takeover` | A platform saying the site behind your subdomain is unclaimed |
| `spf`, `dmarc`, `mta-sts`, `tls-rpt`, `dkim` | Missing, broken or unenforced email protection |
| `domain-expiry`, `transfer-lock` | Registration ending soon, or not locked against transfer |
| `exposed-service`, `host-cve` | Databases, remote desktop and similar on record at Shodan InternetDB. Flaws on CISA's list of the ones attackers use come first |
| `private-address`, `test-site` | Internal addresses in public DNS, open staging sites |
| `dns-redundancy`, `origin-exposed` | Only one name server, or names that give away the server behind your CDN |
| `dnssec`, `caa` | Optional DNS protections that are off |
| `lookalike-domain` | Registered domains that impersonate yours (with `--lookalikes`) |

`watch` also reads certificate transparency logs every run and tells you when a new
certificate is issued for your domain, which catches shadow IT and mis-issuance early.

It also keeps a list of every outside company whose scripts run on your pages, and tells you when a new one
appears, loudest on pages where people type a password. That is how card skimmers arrive, and what PCI DSS
6.4.3 and 11.6.1 ask you to track.

Useful options: `--pages 25` reads more of each site, `--common-names` also asks
public DNS about everyday names like `staging` and `vpn`, `--lookalikes` finds
registered domains that impersonate yours, and `--import-bbot output.json` or
`--import-nuclei results.jsonl` folds in a [BBOT](https://github.com/blacklanternsecurity/bbot)
or Nuclei scan. Set `CROWSNEST_SLACK_WEBHOOK`, `CROWSNEST_DISCORD_WEBHOOK`, or an
SMTP target (`CROWSNEST_SMTP_HOST` plus `CROWSNEST_EMAIL_TO`) to be told when
something changes.

Optional API keys add sources: `VIRUSTOTAL_API_KEY`, `SECURITYTRAILS_API_KEY`,
`OTX_API_KEY`, `SHODAN_API_KEY`, `CHAOS_API_KEY`, `CERTSPOTTER_API_KEY`,
`URLSCAN_API_KEY`.

**Privacy:** discovery asks third-party services about your domain, so they see
that someone looked it up. Limit them with `--sources crtsh,certspotter`.

### Every morning, in GitHub Actions

```yaml
name: Watch
on:
  schedule: [{ cron: "17 5 * * *" }]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: aijacob/crowsnest@v0.7.0
        with:
          domain: example.com
          verify-key: ${{ secrets.CROWSNEST_VERIFY_KEY }}
          slack-webhook: ${{ secrets.SLACK_WEBHOOK }}
```

The report appears in the run summary. Use a private repository: run summaries and
the saved history are visible to anyone who can read the repository.

### crowsnest or BBOT?

BBOT is a recon framework for penetration testers and bug bounty hunters. It has far
more modules and goes much deeper, including brute-forcing and intrusive tests. Use
it for an engagement. crowsnest is for the person who owns the domain and wants a
short, reliable list of what to fix and what changed, on any operating system, with
two dependencies. It deliberately stays on the defensive side of the line: it
detects a weakness with one honest request and never weaponizes it. If you want
exploitation, brute-forcing or fuzzing, run BBOT or Nuclei and import the results
with `--import-bbot` or `--import-nuclei`.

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
| `cache-control` | A login cookie or signed-in page that a CDN may hand to the next visitor, and other replies with cookies that shared caches may store | passive |
| `open-redirect` | Redirect parameter that bounces to an external origin | active |
| `info-disclosure` | Software versions leaked in response headers | passive |
| `inline-active-content` | Uploaded SVG, HTML or XML served inline without a sandbox or attachment disposition | passive |
| `url-text-reflection` | Message parameters (`?error=`, `?message=`) shown back on the page, using a harmless marker | active |
| `exposed-token` | Telegram bot tokens in pages, scripts or error output (shown masked) | passive |
| `exposed-files` | `.env`, `.git`, backups, logs, Terraform state, AI agent and MCP settings and similar, confirmed by their contents | active |
| `exposed-secret` | Live keys (Stripe, GitHub, AWS, OpenAI, Supabase and more) in pages, scripts and source maps (shown masked, never tested) | active |
| `js-library` | jQuery, Bootstrap, Lodash and others older than a published security fix | passive |
| `security-txt` | Missing or expired security contact file | active |
| `exposed-panel` | Management and database tools reachable from the internet (Elasticsearch, Solr, Adminer, phpMyAdmin, Spring actuator, WordPress user list), monitoring and job pages (Prometheus, metrics, Go pprof, Bull Board, Flower, Horizon, Telescope, Traefik, talkative health checks), and self-hosted AI services (Ollama, vLLM, Jupyter, ComfyUI, Qdrant, Chroma, Weaviate) | active |
| `api-exposure` | Public API docs (Swagger/OpenAPI) and enabled GraphQL introspection | active |
| `exposed-mcp` | An MCP server (tools for AI agents) that greets anyone. One standard handshake, no tool is listed or called | active |
| `delivery` | HTTP/2 off, pages sent uncompressed, files that never change fetched on every visit. Informational | active |
| `third-party-script` | Scripts from hosts that served malware (polyfill.io and its relatives) or from names nobody owns any more | active |
| `end-of-support` | PHP, nginx, Apache, OpenSSL and Python release lines that no longer get security fixes | passive |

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
- **Live vulnerability lookup:** `--cve` asks [OSV](https://osv.dev) about the libraries your pages load
  from a CDN and [NVD](https://nvd.nist.gov) about the server versions you show, says what to upgrade to,
  and puts flaws attackers are known to use first. Only product names and versions are sent, never your
  address. If NVD is down it falls back to a small built-in list and says so.
- **Settings to paste:** `crowsnest fix report.json --for nginx` turns a report into the exact lines for
  nginx, Apache, Caddy, Cloudflare, Netlify or Vercel. It changes nothing by itself.
- **Accepted risks:** `--accept accepted.yaml` leaves out what you decided to live with. Each entry needs a
  reason and an end date within a year, and the report still counts them.
  See [accepted.example.yaml](https://github.com/aijacob/crowsnest/blob/main/accepted.example.yaml).
- **More pages:** `scan --pages 20` follows a site's own links and respects robots.txt.
- **CI gate:** `--fail-on high` sets how serious a finding has to be to fail the run. A scan that could not
  look at anything exits with 2, so it never passes for clean.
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

`crowsnest watch` adds `crowsnest/surface/` in front of the engine: `sources.py` and
`dns.py` feed `discover.py`, `ownership.py` decides whether sites may be contacted,
and `snapshot.py` compares the result with the last run.

Adding a check: subclass `crowsnest.checks.base.Check`, implement `analyze`
(passive) or `probe` (active), return `Finding`s with real evidence, and register
it in `crowsnest/checks/__init__.py`.

## Tests

```bash
pytest
```

The suite runs fully offline: scope logic, the SSRF guard, checks against
synthetic responses, fingerprint/dedupe, every report format, diff, and full
`watch` runs against a simulated internet with outages and hostile pages. CI runs it on Python 3.9 through 3.13.

## Safety

crowsnest is for authorized testing only. It enforces a deny-by-default scope and
an explicit authorization affirmation, and it ships none of the offensive tooling
listed in [SECURITY.md](https://github.com/aijacob/crowsnest/blob/main/SECURITY.md).

## License

MIT. See [LICENSE](https://github.com/aijacob/crowsnest/blob/main/LICENSE).
