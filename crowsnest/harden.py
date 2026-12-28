"""Turn a report into settings you can paste into your web server or host.

`crowsnest fix report.json --for nginx` writes only the lines the report calls for. It changes nothing by
itself. The Content-Security-Policy is written in report-only mode on purpose: a policy that blocks the
wrong thing takes a site down, so it has to be watched first.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

SERVERS = ("nginx", "apache", "caddy", "cloudflare", "netlify", "vercel")

_CSP = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
# finding (check id, key) -> header to send
_HEADERS = {
    ("security-headers", "strict-transport-security"): ("Strict-Transport-Security", "max-age=15552000"),
    ("security-headers", "hsts-short"): ("Strict-Transport-Security", "max-age=15552000"),
    ("security-headers", "content-security-policy"): ("Content-Security-Policy-Report-Only", _CSP),
    ("security-headers", "x-content-type-options"): ("X-Content-Type-Options", "nosniff"),
    ("security-headers", "nosniff-value"): ("X-Content-Type-Options", "nosniff"),
    ("security-headers", "referrer-policy"): ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("security-headers", "referrer-value"): ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("security-headers", "clickjacking"): ("X-Frame-Options", "SAMEORIGIN"),
}
_BY_TITLE = {
    "Missing HSTS header": "strict-transport-security", "HSTS is switched off": "hsts-short",
    "HSTS is too short to help": "hsts-short", "Missing Content-Security-Policy": "content-security-policy",
    "Missing X-Content-Type-Options": "x-content-type-options", "Missing Referrer-Policy": "referrer-policy",
    "X-Content-Type-Options has no effect": "nosniff-value", "Full addresses are sent to other sites": "referrer-value",
    "No clickjacking protection": "clickjacking",
}


class Plan:
    """What a report needs, before it is written for one server."""

    def __init__(self, findings: list[dict]):
        self.headers: dict[str, str] = {}
        self.redirect = self.dotfiles = self.old_tls = self.listing = self.banner = self.php_banner = False
        self.by_hand: list[str] = []
        for f in findings:
            check, title = f.get("check_id", ""), f.get("title", "")
            header = _HEADERS.get((check, _BY_TITLE.get(title, "")))
            path = urlsplit(f.get("url", "")).path
            if header:
                self.headers[header[0]] = header[1]
            elif check == "https-redirect":
                self.redirect = True
            elif check == "exposed-files" and path.startswith("/."):
                self.dotfiles = True
            elif check == "tls-config" and (title.startswith("Still accepts") or title.startswith("Weak TLS")):
                self.old_tls = True
            elif check == "directory-listing":
                self.listing = True
            elif check == "info-disclosure":
                if "x-powered-by" in title:
                    self.php_banner = True
                else:
                    self.banner = True
            else:
                self.by_hand.append(f"{title}: {f.get('remediation', '')}".split("\n")[0].strip())

    @property
    def empty(self) -> bool:
        return not (self.headers or self.redirect or self.dotfiles or self.old_tls or self.listing or self.banner
                    or self.php_banner)


def load(text: str) -> list[dict]:
    """Findings from a `scan` or `watch` JSON report."""
    doc = json.loads(text)
    findings = doc.get("findings") if isinstance(doc, dict) else None
    if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        raise ValueError("this is not a crowsnest JSON report")
    return findings


def _nginx(p: Plan) -> list[str]:
    out = []
    if p.redirect:
        out += ["# In the server block for port 80:", "return 301 https://$host$request_uri;", ""]
    body = [f'add_header {k} "{v}" always;' for k, v in p.headers.items()]
    body += ["server_tokens off;"] if p.banner else []
    body += ["fastcgi_hide_header X-Powered-By;", "proxy_hide_header X-Powered-By;"] if p.php_banner else []
    body += ["autoindex off;"] if p.listing else []
    body += ["ssl_protocols TLSv1.2 TLSv1.3;"] if p.old_tls else []
    if p.dotfiles:
        body += ["# Everything that starts with a dot, except the folder certificates are issued through.",
                 "location ~ /\\.(?!well-known/) { return 404; }"]
    if body:
        out += ["# In the server block for port 443:", *body]
    if p.headers:
        out += ["", "# A location block with its own add_header drops the ones above. Repeat them there."]
    return out


def _apache(p: Plan) -> list[str]:
    out = []
    if p.redirect:
        out += ["# In the virtual host for port 80 (or in .htaccess):", "RewriteEngine On",
                "RewriteCond %{HTTPS} !=on", "RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]", ""]
    if p.headers:
        out += ["# Needs mod_headers: a2enmod headers"] + [f'Header always set {k} "{v}"' for k, v in p.headers.items()]
    out += ["Header always unset X-Powered-By", "Header unset X-Powered-By"] if p.php_banner else []
    out += ["Options -Indexes"] if p.listing else []
    out += ['RedirectMatch 404 "/\\.(?!well-known/)"'] if p.dotfiles else []
    if p.banner or p.old_tls:
        out += ["", "# In the main server configuration, not .htaccess:"]
        out += ["ServerTokens Prod", "ServerSignature Off"] if p.banner else []
        out += ["SSLProtocol -all +TLSv1.2 +TLSv1.3"] if p.old_tls else []
    return out


def _caddy(p: Plan) -> list[str]:
    out = []
    if p.headers or p.banner or p.php_banner:
        out += ["header {", *(f'\t{k} "{v}"' for k, v in p.headers.items())]
        out += ["\t-Server"] if p.banner else []
        out += ["\t-X-Powered-By"] if p.php_banner else []
        out += ["\tdefer", "}"]
    if p.dotfiles:
        out += ["@dotfiles {", "\tpath */.*", "\tnot path /.well-known/*", "}", "respond @dotfiles 404"]
    if p.redirect:
        out += ["# Caddy redirects to HTTPS by itself. Remove http:// from the site address and any auto_https off."]
    if p.listing:
        out += ["# Remove `browse` from file_server."]
    if p.old_tls:
        out += ["# Remove `protocols` from the tls block: Caddy's default is TLS 1.2 and 1.3."]
    return out


def _headers_file(p: Plan, where: str) -> list[str]:
    out = []
    if p.headers:
        out += [f"# {where}", "/*", *(f"  {k}: {v}" for k, v in p.headers.items())]
    return out


def _cloudflare(p: Plan) -> list[str]:
    out = _headers_file(p, "Cloudflare Pages: a file named _headers in the folder you publish. For other sites, "
                           "add the same lines under Rules > Transform Rules > Response headers.")
    out += ["# SSL/TLS > Edge Certificates: turn on Always Use HTTPS."] if p.redirect else []
    out += ["# SSL/TLS > Edge Certificates: set Minimum TLS Version to 1.2."] if p.old_tls else []
    out += ['# Security > WAF, custom rule, action Block:',
            '#   (http.request.uri.path contains "/." and not starts_with(http.request.uri.path, "/.well-known/"))'
            ] if p.dotfiles else []
    return out


def _netlify(p: Plan) -> list[str]:
    out = _headers_file(p, "A file named _headers in the folder you publish.")
    out += ["# Domain management > HTTPS: turn on Force HTTPS."] if p.redirect else []
    out += ["# Remove the dotfiles from the folder you publish."] if p.dotfiles else []
    return out


def _vercel(p: Plan) -> list[str]:
    if not p.headers:
        return []
    rule = {"source": "/(.*)", "headers": [{"key": k, "value": v} for k, v in p.headers.items()]}
    return [json.dumps({"headers": [rule]}, indent=2)]


_WRITERS = {"nginx": _nginx, "apache": _apache, "caddy": _caddy, "cloudflare": _cloudflare, "netlify": _netlify,
            "vercel": _vercel}


def write(findings: list[dict], server: str) -> tuple[str, list[str]]:
    """(settings to paste, notes for the person). The settings hold nothing that came from the site, so a
    hostile page cannot put a line in your server configuration."""
    plan = Plan(findings)
    settings = "\n".join(_WRITERS[server](plan)).strip()
    notes = []
    if "Content-Security-Policy-Report-Only" in plan.headers:
        notes.append("The Content-Security-Policy only reports for now. Open the site, read the browser console, add "
                     "the hosts you use, then rename the header to Content-Security-Policy.")
    if "Strict-Transport-Security" in plan.headers:
        notes.append("Strict-Transport-Security makes browsers refuse plain HTTP for 180 days. Send it only when every "
                     "page works over HTTPS.")
    return settings, notes + [f"By hand: {t}" for t in dict.fromkeys(plan.by_hand)]
