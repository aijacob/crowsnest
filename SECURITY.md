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

## Operator-safety features

- **SSRF guard:** hosts resolving to private, loopback, link-local (incl. the
  `169.254.169.254` cloud-metadata address), reserved, or multicast ranges are
  refused unless `allow_private` is explicitly set.
- **Redirect re-authorization:** every hop of a redirect chain is re-checked
  against scope, so a target cannot bounce the scanner off-scope.
- **No secrets in output:** the audit log records method, URL, and status only —
  never bodies, headers you send, or credentials.
- **Polite by default:** honest User-Agent, rate-limited requests, TLS
  verification on.

## Reporting a vulnerability in crowsnest itself

Open a private security advisory on the GitHub repository. Please do not file a
public issue for an unpatched flaw.
