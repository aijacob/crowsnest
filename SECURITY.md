# Security model and non-goals

crowsnest is built to be safe for the operator to run and safe for the ecosystem
to have in the open. Its scope is deliberately narrow.

## What it does

- Checks web targets for **configuration and hygiene weaknesses** (security
  headers, cookie flags, CORS policy, HTTP-to-HTTPS redirect, version banners).
- Reports every finding with **directly observed, reproducible evidence**.
- Enforces **authorization**: deny-by-default host allowlist, an explicit
  `--i-am-authorized` affirmation, and an append-only audit trail.

## Non-goals (intentionally absent)

crowsnest does **not** ship, and will not accept contributions adding:

- Exploit or payload generation of any kind.
- WAF, IDS, or anti-bot / CAPTCHA **evasion or bypass**.
- TLS or header **fingerprint spoofing** to look like a browser.
- Webshell, LFI wrapper, or remote-code-execution tooling.
- Credential brute-forcing or password spraying.
- Any feature whose primary purpose is to defeat a defense rather than measure one.

These are excluded on purpose. A scanner that confirms a misconfiguration with
one honest request is useful to defenders; a framework that weaponizes the
finding is a different, and riskier, kind of tool.

## Attack surface monitoring

- `discover` contacts public record services and DNS resolvers, never the domain's
  own sites.
- `watch` contacts sites only after a TXT record proves control of the domain. The
  expected value is an HMAC under a key kept on your machine (`verify.key`, readable
  only by you), so another person's record is not accepted.
- Hosts on third-party platforms are looked at once and never probed. Hosts with
  internal addresses are never contacted.
- `--common-names` asks public DNS about a fixed list of everyday names, for verified
  domains only. It guesses names, never passwords or paths.
- Exposed files are confirmed from their first 64 KB and not kept. Reports name the
  variables in an exposed `.env`, never their values. Leaked keys are masked and are
  never tried against the service they belong to.
- `exposed-panel` only ever sends GET requests and never submits a login or credential;
  it confirms each interface from a signature in the page body.
- `api-exposure` sends exactly one GraphQL request, a standard read-only introspection
  query. No query, mutation or payload is ever run against your data.
- `exposed-mcp` sends one standard MCP `initialize` greeting per path, without a login. It never lists or
  calls a tool.
- `cors-reflection` sends up to four GETs with a different `Origin` header and reads the reply headers.
- `tls-config` offers TLS 1.1 and 1.0 on their own to see whether they are still accepted. Nothing is sent
  over those connections.
- `third-party-script` asks DNS whether the hosts your scripts come from exist. It never contacts them.
- `--cve` sends product names and versions to OSV and NVD, never an address. Nothing is sent to your site
  because of a match.
- `crowsnest fix` prints settings and changes nothing. They are built from fixed text, never from what a
  site answered.
- Lookalike-domain discovery and the certificate transparency watch read public DNS and
  logs only. They never contact the lookalike's or certificate's hosts.
- Imported BBOT and Nuclei findings are kept as unconfirmed and clearly labelled;
  crowsnest runs none of those tools and ships no exploit engine.
- Saved runs list your open problems. They are written readable only by you.

## Operator-safety features

- **SSRF guard:** hosts resolving to private, loopback, link-local (incl. the
  `169.254.169.254` cloud-metadata address), reserved, or multicast ranges are
  refused unless `allow_private` is explicitly set.
- **No second lookup:** connections go to the addresses that passed the check, so a
  name that changes its answer in between (DNS rebinding) gets nowhere. When an HTTP
  proxy is configured, the proxy resolves names and this does not apply.
- **Bounded reads:** a response is cut off at a size cap, decompressed size included.
- **Redirect re-authorization:** every hop of a redirect chain is re-checked
  against scope, so a target cannot bounce the scanner off-scope.
- **No secrets in output:** the audit log records method, URL, and status only —
  never bodies, headers you send, or credentials.
- **Polite by default:** honest User-Agent, rate-limited requests, TLS
  verification on.

## Reporting a vulnerability in crowsnest itself

Open a private security advisory on the GitHub repository. Please do not file a
public issue for an unpatched flaw.
