"""Checks that used to miss things or raise false alarms, and the features added with them."""

import asyncio
import json
import re
import socket
import ssl
import subprocess
import threading
from datetime import date
from pathlib import Path

import httpx
import pytest

from crowsnest import __version__, accepted, advisories, cli, harden
from crowsnest.audit import AuditLog
from crowsnest.checks import _htmlutil as H
from crowsnest.checks import tls_config
from crowsnest.checks.active_content import InlineActiveContentCheck
from crowsnest.checks.cookies import CookieSecurityCheck
from crowsnest.checks.cors import CorsReflectionCheck
from crowsnest.checks.dir_listing import DirectoryListingCheck
from crowsnest.checks.end_of_support import EndOfSupportCheck, lookup
from crowsnest.checks.exposed_secret import scan_text
from crowsnest.checks.mixed_content import MixedContentCheck
from crowsnest.checks.security_headers import SecurityHeadersCheck
from crowsnest.checks.sri import SubresourceIntegrityCheck
from crowsnest.checks.third_party import ThirdPartyScriptCheck
from crowsnest.engine import Engine
from crowsnest.findings import Finding
from crowsnest.http import ScopedClient
from crowsnest.scope import Scope

URL = "https://example.com/"
ROOT = Path(__file__).parent.parent


def resp(body="", status=200, url=URL, **headers):
    pairs = [("content-type", "text/html")] if "content_type" not in headers else []
    for name, value in headers.items():
        pairs += [(name.replace("_", "-"), v) for v in (value if isinstance(value, list) else [value])]
    return httpx.Response(status, headers=pairs, text=body, request=httpx.Request("GET", url))


def scope(missing=()):
    def resolve(host, port):
        if host in missing:
            raise socket.gaierror(socket.EAI_NONAME, "unknown")
        return [(2, 1, 6, "", ("93.184.216.34", 0))]
    return Scope(hosts={"example.com"}, resolver=resolve)


def probe(check, handler, missing=()):
    async def go():
        async with ScopedClient(scope(missing), AuditLog(), rate_per_sec=0,
                                transport=httpx.MockTransport(handler)) as client:
            return await check.probe(client, URL)
    return asyncio.run(go())


# ---- cookies ----

def cookies(*values):
    return {f.key: f for f in CookieSecurityCheck().analyze(URL, resp(set_cookie=list(values)))}


def test_cookie_flags_are_read_as_attributes_not_as_text():
    found = cookies("__Secure-sid=httponly-samesite; Path=/")
    assert "Secure, HttpOnly, SameSite" in found["__Secure-sid"].title
    assert "refuse" in found["__Secure-sid:refused"].title


def test_cookies_a_script_has_to_read_are_not_asked_for_httponly():
    assert cookies("XSRF-TOKEN=a; Secure; SameSite=Lax", "_ga=1; Secure; SameSite=Lax", "lang=en; Secure; SameSite=Lax") == {}
    assert cookies("session=a; Secure; SameSite=Lax")["session"].severity == "medium"
    assert cookies("flash=a; Secure; SameSite=Lax")["flash"].severity == "low"


def test_deleting_a_cookie_is_not_a_finding():
    assert cookies("sid=; Max-Age=0", "sid2=; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "sid3=; expires=Thu, 01-Jan-1970 00:00:01 GMT") == {}
    assert "sid" in cookies("sid=a; Expires=not a date")


# ---- headers ----

GOOD = {"strict_transport_security": "max-age=31536000", "x_content_type_options": "nosniff",
        "referrer_policy": "same-origin", "x_frame_options": "DENY"}


def headers(url=URL, **values):
    return {f.key: f for f in SecurityHeadersCheck().analyze(url, resp(url=url, **{**GOOD, **values}))}


@pytest.mark.parametrize("policy,weak", [
    ("default-src 'self'", False),
    ("script-src 'self' 'unsafe-inline'", True),
    ("script-src 'unsafe-inline' 'nonce-abc'", False),       # the nonce switches unsafe-inline off
    ("script-src https: 'strict-dynamic' 'nonce-abc'", False),
    ("script-src https:", True),
    ("img-src 'self'", True),
    ("default-src *; script-src 'self'", False),
    ("script-src 'none'; script-src *", False),              # browsers keep the first copy
])
def test_csp_is_judged_by_what_it_stops(policy, weak):
    assert ("csp-weak-script" in headers(content_security_policy=policy)) is weak


def test_header_values_that_do_nothing():
    csp = {"content_security_policy": "default-src 'self'"}
    assert headers(**csp, strict_transport_security="max-age=0")["hsts-short"].severity == "medium"
    assert "hsts-short" in headers(**csp, strict_transport_security="max-age=300")
    assert "nosniff-value" in headers(**csp, x_content_type_options="sniff")
    assert "referrer-value" in headers(**csp, referrer_policy="unsafe-url")
    assert headers(**csp) == {}


def test_report_only_policy_is_a_start_not_a_gap():
    f = headers(content_security_policy_report_only="default-src 'self'")["content-security-policy"]
    assert f.severity == "low" and "only reports" in f.title


def test_hsts_is_not_expected_over_plain_http():
    found = SecurityHeadersCheck().analyze("http://example.com/", resp(url="http://example.com/"))
    assert "strict-transport-security" not in {f.key for f in found}


# ---- what a page loads ----

def test_a_link_to_an_http_site_is_not_mixed_content():
    quiet = '<a href="http://example.org/">x</a><link rel="canonical" href="http://example.com/">'
    assert MixedContentCheck().analyze(URL, resp(quiet)) == []
    for loud in ('<img src="http://x.test/a.png">', '<link rel=stylesheet href="http://x.test/a.css">', '<form action="http://x.test/">'):
        assert MixedContentCheck().analyze(URL, resp(loud)), loud


def test_sri_asks_only_for_things_that_run_and_stay_the_same():
    quiet = ('<link rel="preconnect" href="https://cdn.test"><link rel=canonical href="https://www.test/">'
             '<link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet">')
    assert SubresourceIntegrityCheck().analyze(URL, resp(quiet)) == []
    assert SubresourceIntegrityCheck().analyze(URL, resp('<link rel="stylesheet" href="https://cdn.test/a.css">'))


def test_an_article_about_directory_listings_is_not_one():
    assert DirectoryListingCheck().analyze(URL, resp("<title>Tips</title><p>Turn off Index of / pages</p>")) == []
    assert DirectoryListingCheck().analyze(URL, resp("<h1>Index of /files</h1>"))


def test_a_folder_page_is_not_an_upload():
    check = InlineActiveContentCheck()
    assert check.analyze(URL + "media/press", resp("<p>news</p>")) == []
    assert check.analyze(URL + "files/", resp("", 403)) == []
    assert check.analyze(URL + "files/cv.html", resp("<p>hi</p>"))


def test_unclosed_tags_do_not_stall_the_reader():
    for part in ("<script ", "<link ", "<title>", "<a href=", "https://"):
        page = resp(part * (1_000_000 // len(part)))
        for check in (MixedContentCheck(), SubresourceIntegrityCheck(), DirectoryListingCheck()):
            check.analyze(URL, page)
        H.script_sources(page.text)


# ---- CORS ----

@pytest.mark.parametrize("trusts,words", [
    (lambda o: True, "any site"),
    (lambda o: o == "null", "sandboxed frames"),
    (lambda o: o.startswith("https://example.com"), "starts with example.com"),
    (lambda o: o.endswith("example.com"), "ends with example.com"),
])
def test_cors_mistakes(trusts, words):
    def handler(request):
        origin = request.headers.get("origin", "")
        extra = {"access-control-allow-origin": origin, "access-control-allow-credentials": "true"} if trusts(origin) else {}
        return httpx.Response(200, headers=extra)
    found = probe(CorsReflectionCheck(), handler)
    assert len(found) == 1 and found[0].severity == "high" and words in found[0].evidence


def test_cors_with_an_exact_list_is_quiet():
    def handler(request):
        ok = request.headers.get("origin") == "https://app.example.com"
        return httpx.Response(200, headers={"access-control-allow-origin": "https://app.example.com",
                                            "access-control-allow-credentials": "true"} if ok else {})
    assert probe(CorsReflectionCheck(), handler) == []


# ---- TLS ----

@pytest.mark.parametrize("oldest,expected", [("TLSv1_1", ["TLSv1.1"]), ("TLSv1_2", [])])
def test_retired_tls_versions_are_offered_on_their_own(tmp_path, oldest, expected):
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("needs the openssl command")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_ciphers("ALL:@SECLEVEL=0")
    context.minimum_version = ssl.TLSVersion[oldest]
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                raw, _ = server.accept()
            except OSError:
                return
            try:
                context.wrap_socket(raw, server_side=True).close()
            except OSError:
                raw.close()
    threading.Thread(target=serve, daemon=True).start()
    try:
        assert tls_config._old_versions("localhost", server.getsockname()[1], "127.0.0.1") == expected
    finally:
        server.close()


def test_old_versions_are_reported():
    from datetime import datetime, timezone
    found = tls_config.evaluate(URL, "TLSv1.3", None, None, datetime.now(timezone.utc), ["TLSv1.1", "TLSv1"])
    assert [f.title for f in found] == ["Still accepts TLSv1.1 and TLSv1"]


# ---- third-party scripts ----

def scripts(*sources):
    html = "".join(f'<script src="{s}"></script>' for s in sources)
    return lambda request: httpx.Response(200, text=html, headers={"content-type": "text/html"})


def test_scripts_from_hostile_and_missing_hosts():
    page = scripts("https://cdn.polyfill.io/v3/polyfill.min.js", "//cdn.gone.test/a.js", "https://js.stripe.com/v3/", "/own.js")
    found = {f.key: f.severity for f in probe(ThirdPartyScriptCheck(), page, missing={"cdn.gone.test"})}
    assert found == {"hostile:polyfill.io": "critical", "gone:cdn.gone.test": "high"}
    assert probe(ThirdPartyScriptCheck(), scripts("https://notpolyfill.io/a.js", "https://polyfill.io.test/a.js")) == []


def test_a_dns_outage_is_not_a_missing_name():
    def broken(host, port):
        if host == "example.com":
            return [(2, 1, 6, "", ("93.184.216.34", 0))]
        raise socket.gaierror(socket.EAI_AGAIN, "try again")

    async def go():
        async with ScopedClient(Scope(hosts={"example.com"}, resolver=broken), AuditLog(), rate_per_sec=0,
                                transport=httpx.MockTransport(scripts("https://cdn.test/a.js"))) as client:
            return await ThirdPartyScriptCheck().probe(client, URL)
    assert asyncio.run(go()) == []


# ---- end of support ----

def test_end_of_support():
    assert lookup("PHP", "7.4.1", date(2026, 1, 1))[1] == "7.4"
    assert lookup("PHP", "7.4.1", date(2022, 1, 1)) is None
    assert lookup("PHP", "99.1", date(2026, 1, 1)) is None and lookup("Caddy", "1.0", date(2026, 1, 1)) is None
    one = EndOfSupportCheck().analyze(URL, resp(server="Apache/2.2.15", x_powered_by="PHP/5.6.40"))
    assert [f.severity for f in one] == ["medium", "medium"]
    ubuntu = EndOfSupportCheck().analyze(URL, resp(server="nginx/1.18.0 (Ubuntu)"))
    assert [f.severity for f in ubuntu] == ["info"]


# ---- secrets ----

def test_more_keys_and_no_placeholders():
    hexes = "3f9a1c7be24d8056" * 4
    live = {"Hugging Face token": "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgH", "DigitalOcean token": "dop_v1_" + hexes,
            "Supabase secret key": "sb_secret_" + "aB3dE5gH7jK9mN1pQ3sT5v",
            "Database address with its password": "postgres://app:tr0ub4dor-9x@db.shop.net"}
    for kind, value in live.items():
        assert [k for k, _, _ in scan_text(f'key="{value}"')] == [kind]
    for quiet in ("postgres://user:password@db.shop.net", "postgres://${USER}:${PASS}@db.shop.net", "mysql://localhost/db",
                  "sb_publishable_aB3dE5gH7jK9mN1pQ3sT5v"):
        assert scan_text(quiet) == [], quiet


# ---- live lookups ----

def test_packages_are_read_from_cdn_addresses():
    got = advisories.cdn_packages([
        "https://cdn.jsdelivr.net/npm/@scope/pkg@1.2.3/dist/a.js", "//cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.10/lodash.min.js",
        "https://unpkg.com/react@18", "https://code.jquery.com/jquery-3.4.1.min.js", "https://cdn.jsdelivr.net/gh/a/b@1.2.3/x.js",
        "https://cdn.jsdelivr.net/combine/npm/vue@2.6.10,npm/axios@0.21.0/dist/axios.js"])
    assert [(n, v) for n, v, _ in got] == [("@scope/pkg", "1.2.3"), ("lodash", "4.17.10"), ("jquery", "3.4.1"),
                                           ("vue", "2.6.10"), ("axios", "0.21.0")]


def _vuln(cve, severity, **event):
    return {"id": "GHSA-" + cve, "aliases": [cve], "database_specific": {"severity": severity},
            "affected": [{"package": {"name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, event]}]}]}


def _nvd(cve, severity, used=False, **bounds):
    match = {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", **bounds}
    return {"cve": {"id": cve, "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": severity}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [match]}]}], **({"cisaExploitAdd": "2021-11-03"} if used else {})}}


def look_up(findings, libraries, osv=None, nvd=None):
    asked = []

    def handler(request):
        asked.append(f"{request.url} {request.content.decode()}")
        answer = osv if "osv" in request.url.host else nvd
        return httpx.Response(200, json=answer) if answer is not None else httpx.Response(503)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await advisories.enrich_live(client, findings, libraries)
    return (*asyncio.run(go()), asked)


def banner(text):
    return Finding("info-disclosure", "Version", "low", "https://secret-client.example/", text, "hide it")


def test_library_lookup_says_what_to_upgrade_to():
    osv = {"vulns": [_vuln("CVE-1", "MODERATE", fixed="4.17.11"), _vuln("CVE-2", "CRITICAL", fixed="4.17.21"),
                     {**_vuln("CVE-3", "HIGH", fixed="9.0.0"), "withdrawn": "2026-01-01"}]}
    found, failed, asked = look_up([], {("lodash", "4.17.10"): ("https://secret-client.example/", "https://cdn.test/l.js")}, osv)
    assert not failed and len(found) == 1
    assert found[0].severity == "critical" and "4.17.21 or later" in found[0].remediation and "CVE-3" not in found[0].evidence
    assert "secret-client" not in "".join(asked)
    newer = look_up([], {("lodash", "4.17.10"): (URL, "s")}, {"vulns": [_vuln("CVE-4", "LOW", last_affected="4.17.30")]})[0]
    assert "newer than 4.17.30" in newer[0].remediation


def test_server_lookup_ranks_what_attackers_use():
    nvd = {"vulnerabilities": [
        _nvd("CVE-2024-1", "CRITICAL", versionEndExcluding="2.4.60"), _nvd("CVE-2021-2", "HIGH", True, versionEndExcluding="2.4.50"),
        _nvd("CVE-1999-3", "CRITICAL"), _nvd("CVE-2020-4", "HIGH", versionEndExcluding="2.4.49")]}
    found, failed, asked = look_up([banner("server: Apache/2.4.49 (Unix)")], {}, nvd=nvd)
    assert not failed and found[0].severity == "high" and "matches 2 CVEs" in found[0].evidence
    assert found[0].evidence.index("CVE-2021-2") < found[0].evidence.index("CVE-2024-1")
    assert "secret-client" not in "".join(asked)
    assert look_up([banner("server: Apache/2.4.49 (Ubuntu)")], {}, nvd=nvd)[0][0].severity == "low"


def test_lookup_outage_falls_back_and_is_reported():
    found, failed, _ = look_up([banner("server: nginx/1.20.0")], {("lodash", "4.17.10"): (URL, "s")})
    assert "CVE-2021-23017" in found[0].evidence and len(failed) == 2


# ---- the engine ----

def test_one_crashing_check_does_not_end_the_scan():
    class Broken(SecurityHeadersCheck):
        id = "broken"

        def analyze(self, url, response):
            raise ValueError("odd page")
    engine = Engine(scope(), AuditLog(), checks=[Broken(), SecurityHeadersCheck()], rate_per_sec=0,
                    transport=httpx.MockTransport(lambda r: httpx.Response(403, text="no")))
    result = asyncio.run(engine.scan([URL]))
    assert result.errors[0]["error"] == "check_failed: ValueError" and result.findings
    assert ("example.com", "broken") not in result.completed
    assert "HTTP 403" in result.notes[0]


# ---- fix ----

def finding(check, title, url=URL):
    return {"check_id": check, "title": title, "url": url, "remediation": "Do the thing.\nMore."}


EVERYTHING = [finding("security-headers", t) for t in harden._BY_TITLE] + [
    finding("https-redirect", "HTTP not redirected to HTTPS"), finding("exposed-files", "Git repository is public", URL + ".git/HEAD"),
    finding("tls-config", "Still accepts TLSv1.1"), finding("directory-listing", "Directory listing exposed"),
    finding("info-disclosure", "Version disclosed in server header"), finding("info-disclosure", "Version disclosed in x-powered-by header"),
    finding("cors-reflection", "CORS x")]


@pytest.mark.parametrize("server", harden.SERVERS)
def test_settings_for_every_server(server):
    text, notes = harden.write(EVERYTHING, server)
    assert "nosniff" in text and "Report-Only" in text
    assert any("CORS x: Do the thing." in n for n in notes) and not any("More." in n for n in notes)
    assert harden.write([], server) == ("", [])


def test_settings_hold_nothing_that_came_from_the_site():
    evil = [{**f, "url": "https://example.com/.x\n}evil{", "evidence": "evil", "remediation": "evil"} for f in EVERYTHING]
    for server in harden.SERVERS:
        assert "evil" not in harden.write(evil, server)[0]


def test_titles_the_fix_command_knows_are_the_ones_the_checks_write():
    seen = set()
    for values in ({}, {"strict_transport_security": "max-age=0", "x_content_type_options": "x", "referrer_policy": "unsafe-url"},
                   {"strict_transport_security": "max-age=9"}):
        seen |= {f.title for f in SecurityHeadersCheck().analyze(URL, resp(**values))}
    assert set(harden._BY_TITLE) <= seen


def test_fix_command(tmp_path, capsys):
    report = tmp_path / "r.json"
    report.write_text(json.dumps({"findings": EVERYTHING}))
    assert cli.main(["fix", str(report), "--for", "nginx"]) == 0
    assert "server_tokens off;" in capsys.readouterr().out
    report.write_text("[]")
    assert cli.main(["fix", str(report), "--for", "nginx"]) == 2


# ---- accepted risks ----

@pytest.mark.parametrize("entry,message", [
    ("{check: caa, until: 2026-12-31}", "needs a reason"),
    ("{check: caa, reason: x}", "needs an end date"),
    ("{check: caa, reason: x, until: 2099-01-01}", "within a year"),
    ("{reason: x, until: 2026-12-31}", "fingerprint or a check"),
    ("nonsense", "needs a reason"),
])
def test_accepting_forever_or_without_a_reason_is_refused(tmp_path, entry, message):
    path = tmp_path / "a.yaml"
    path.write_text(f"accepted:\n  - {entry}\n")
    with pytest.raises(accepted.AcceptedError, match=message):
        accepted.load(path, date(2026, 6, 1))


def test_accepted_entries_run_out(tmp_path):
    path = tmp_path / "a.yaml"
    path.write_text("accepted:\n  - {check: caa, url: 'https://example.com', reason: x, until: 2026-06-30}\n")
    live, over = accepted.load(path, date(2026, 6, 30))
    assert live and not over
    keep, gone = accepted.split([{"fingerprint": "1", "check_id": "caa", "url": URL}, {"fingerprint": "2", "check_id": "caa", "url": URL + "x"}], live)
    assert [f["fingerprint"] for f in keep] == ["2"] and gone[0]["accepted"]["reason"] == "x"
    assert accepted.load(path, date(2026, 7, 1))[0] == []


# ---- releases ----

def test_one_version_everywhere():
    """0.5.0 and 0.6.0 were written down and never released, while the README named a tag that did not
    exist. Everything that states the version has to agree."""
    pyproject = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    changelog = re.search(r"^## \[(\d[^\]]*)\]", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M).group(1)
    readme = set(re.findall(r"aijacob/crowsnest@v([\d.]+)", (ROOT / "README.md").read_text(encoding="utf-8")))
    assert {pyproject, changelog, *readme} == {__version__}
