"""The checks and client behavior added for attack surface monitoring."""

import asyncio
import base64
import http.server
import json
import threading
import xml.etree.ElementTree as ET

import httpx
import pytest

from crowsnest.audit import AuditLog
from crowsnest.checks import tls_config
from crowsnest.checks.exposed_files import ExposedFilesCheck
from crowsnest.checks.exposed_panel import ExposedPanelCheck
from crowsnest.checks.exposed_mcp import ExposedMcpCheck
from crowsnest.checks.api_exposure import ApiExposureCheck
from crowsnest.checks.exposed_secret import ExposedSecretCheck, scan_text
from crowsnest.checks.js_library import JsLibraryCheck, outdated
from crowsnest.checks.security_txt import SecurityTxtCheck
from crowsnest.engine import Engine, ScanResult
from crowsnest.findings import Finding
from crowsnest.http import ScopedClient
from crowsnest.report import to_csv, to_junit
from crowsnest.scope import Scope, ScopeError

PUBLIC = "93.184.216.34"
# Assembled at run time so this file never contains a string that looks like a live key.
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GITHUB = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3gH5"


def scope(*hosts, ip=PUBLIC):
    s = Scope(hosts=set(hosts))
    s.resolver = lambda *a, **k: [(2, 1, 6, "", (ip, 0))]
    return s


def client(handler, **kw):
    return ScopedClient(scope("example.com", "*.example.com"), AuditLog(), rate_per_sec=0,
                        transport=httpx.MockTransport(handler), **kw)


def probe(check, handler, url="https://example.com/"):
    async def go():
        async with client(handler) as c:
            return await check.probe(c, url)
    return asyncio.run(go())


def pages(mapping, status=404):
    def handler(request):
        found = mapping.get(request.url.path)
        if found is None:
            return httpx.Response(status, text="<html>nothing here</html>", headers={"content-type": "text/html"})
        body, ctype = found if isinstance(found, tuple) else (found, "text/plain")
        return httpx.Response(200, content=body, headers={"content-type": ctype})
    return handler


# ---- exposed files ----

def test_env_file_reported_without_values():
    found = probe(ExposedFilesCheck(), pages({"/.env": "APP_KEY=hunter2secret\nDB_PASSWORD=swordfish\n"}))
    assert [f.severity for f in found] == ["critical"]
    assert "DB_PASSWORD" in found[0].evidence
    assert "swordfish" not in json.dumps(found[0].to_dict()) and "hunter2" not in found[0].evidence


def test_site_that_answers_200_to_everything_is_not_flagged():
    page = "<html><head><title>Welcome</title></head><body>FOO=1\nBAR=2</body></html>"
    handler = lambda request: httpx.Response(200, text=page, headers={"content-type": "text/html"})
    assert probe(ExposedFilesCheck(), handler) == []


def test_git_and_sql_dump_need_their_own_signature():
    found = probe(ExposedFilesCheck(), pages({"/.git/HEAD": "ref: refs/heads/main\n", "/dump.sql": "hello"}))
    assert [f.key for f in found] == ["/.git/HEAD"]


def test_exposed_files_asks_each_site_once():
    calls = []
    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(404)
    check = ExposedFilesCheck()
    probe(check, handler)
    before = len(calls)
    probe(check, handler, "https://example.com/other")
    assert len(calls) == before


# ---- secrets ----

def test_secret_found_in_script_and_masked():
    found = probe(ExposedSecretCheck(), pages({
        "/": ('<script src="/app.js"></script>', "text/html"),
        "/app.js": (f'const k="{STRIPE}";', "application/javascript")}))
    assert len(found) == 1 and found[0].severity == "critical"
    assert STRIPE not in json.dumps(found[0].to_dict()) + found[0].key
    assert "/app.js" in found[0].evidence


def test_secret_in_source_map_and_map_itself_reported():
    found = probe(ExposedSecretCheck(), pages({
        "/": ('<script src="/a.js"></script>', "text/html"),
        "/a.js": ("x()\n//# sourceMappingURL=a.js.map", "application/javascript"),
        "/a.js.map": (json.dumps({"sourcesContent": [f"token = '{GITHUB}'"]}), "application/json")}))
    assert {f.title for f in found} == {"Original source code is public", "GitHub token visible to every visitor"}


def test_scripts_outside_scope_are_not_fetched():
    asked = []
    def handler(request):
        asked.append(request.url.host)
        return httpx.Response(200, text='<script src="https://cdn.other.com/x.js"></script>',
                              headers={"content-type": "text/html"})
    probe(ExposedSecretCheck(), handler)
    assert set(asked) == {"example.com"}


def _jwt(claims):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(claims)}.{'a1B2c3D4e5F6' * 3}"


def test_public_and_placeholder_keys_are_ignored():
    assert scan_text(_jwt({"role": "service_role", "ref": "abc"}))[0][0] == "Supabase service key"
    assert scan_text(_jwt({"role": "anon", "ref": "abc"})) == []
    assert scan_text("pk_" + "live_4eC39HqLyjWDarjtT1zdp7dc AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY") == []
    assert scan_text("AKIA" + "IOSFODNN7EXAMPLE") == []


# ---- libraries ----

@pytest.mark.parametrize("src,expected", [
    ("https://code.jquery.com/jquery-3.4.1.min.js", ("jQuery", "3.4.1")),
    ("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.3.1/jquery.min.js", ("jQuery", "3.3.1")),
    ("https://cdn.jsdelivr.net/npm/bootstrap@4.1.0/dist/js/bootstrap.min.js", ("Bootstrap", "4.1.0")),
    ("/wp-includes/js/jquery/jquery.min.js?ver=1.12.4", ("jQuery", "1.12.4")),
    ("https://code.jquery.com/jquery-3.7.1.min.js", None),
    ("https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.min.js", None),
    ("https://cdn.jsdelivr.net/npm/bootstrap@3.4.1/dist/js/bootstrap.min.js", None),
    ("/wp-content/plugins/slider/js/lodash.min.js?ver=1.0.2", None),
    ("/js/jquery-migrate-1.4.1.min.js", None),
    ("https://cdn.jsdelivr.net/npm/@angular/core@17.0.0/x.js", None),
])
def test_library_versions(src, expected):
    hit = outdated(src)
    assert (hit[:2] if hit else None) == expected


def test_library_check_reports_once():
    html = '<script src="/jquery-1.9.1.js"></script><script src="/v/jquery-1.9.1.js"></script>'
    resp = httpx.Response(200, text=html, headers={"content-type": "text/html"})
    assert len(JsLibraryCheck().analyze("https://example.com/", resp)) == 1


def test_security_txt():
    path = "/.well-known/security.txt"
    assert probe(SecurityTxtCheck(), pages({}))[0].severity == "info"
    assert probe(SecurityTxtCheck(), pages({path: "Contact: a@example.com\nExpires: 2999-01-01T00:00:00Z"})) == []
    old = probe(SecurityTxtCheck(), pages({path: "Contact: a@example.com\nExpires: 2020-01-01T00:00:00Z"}))
    assert old[0].key == "expired"


# ---- certificate check no longer blames the certificate for a closed port ----

def test_closed_port_is_not_an_invalid_certificate(monkeypatch):
    def refuse(*a, **k):
        raise ConnectionRefusedError("refused")
    monkeypatch.setattr(tls_config.socket, "create_connection", refuse)
    assert tls_config._inspect("example.com", 443, PUBLIC) == (None, None, None)


def test_certificate_problem_is_reported_even_when_the_page_cannot_load(monkeypatch):
    monkeypatch.setattr(tls_config, "_inspect", lambda *a: ("TLSv1.3", None, "certificate has expired"))
    monkeypatch.setattr(tls_config, "_old_versions", lambda *a: [])
    def handler(request):
        raise httpx.ConnectError("certificate verify failed")
    result = asyncio.run(Engine(scope("example.com"), AuditLog(), rate_per_sec=0,
                                transport=httpx.MockTransport(handler)).scan(["https://example.com/"]))
    assert [f.title for f in result.findings] == ["Invalid TLS certificate"]


# ---- client safety ----

def test_reading_stops_at_the_size_cap():
    async def go():
        async with client(lambda r: httpx.Response(200, content=b"x" * 100_000), max_body=1000) as c:
            return await c.get("https://example.com/")
    assert len(asyncio.run(go()).content) == 1000


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.0.1", "::1",
                                "::ffff:127.0.0.1", "fd00::1", "0.0.0.0"])
def test_internal_addresses_refused(ip):
    with pytest.raises(ScopeError):
        scope("example.com", ip=ip).check("https://example.com/")


@pytest.fixture
def no_proxy(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def local_site():
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.headers["Host"])
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"internal")

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port, hits
    server.shutdown()


def test_connects_to_the_vetted_address(no_proxy, local_site):
    port, hits = local_site
    s = scope("site.example", ip="127.0.0.1")
    s.allow_private = True

    async def go():
        async with ScopedClient(s, AuditLog(), rate_per_sec=0) as c:
            return await c.get(f"http://site.example:{port}/")
    assert asyncio.run(go()).text == "internal"
    assert hits == [f"site.example:{port}"]


def test_dns_rebinding_gets_nowhere(no_proxy, local_site):
    """The name passes the scope check with a public address, then turns into 127.0.0.1."""
    port, hits = local_site
    answers = iter([PUBLIC])
    s = Scope(hosts={"rebind.example"})
    s.resolver = lambda *a, **k: [(2, 1, 6, "", (next(answers, "127.0.0.1"), 0))]

    async def go():
        async with ScopedClient(s, AuditLog(), rate_per_sec=0) as c:
            await c.get(f"http://rebind.example:{port}/")
    with pytest.raises(httpx.ConnectError):
        asyncio.run(go())
    assert hits == []


# ---- crawling ----

def test_crawl_is_bounded_polite_and_per_page(monkeypatch):
    monkeypatch.setattr(tls_config, "_inspect", lambda *a: ("TLSv1.3", None, None))
    monkeypatch.setattr(tls_config, "_old_versions", lambda *a: [])
    asked = []

    def handler(request):
        asked.append(request.url.path)
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /private", headers={"content-type": "text/plain"})
        links = "".join(f'<a href="/p{i}">x</a>' for i in range(50))
        return httpx.Response(200, headers={"content-type": "text/html"}, text=(
            f'<a href="/logout">x</a><a href="/private/a">x</a><a href="https://other.com/">x</a>{links}'
            '<img src="http://plain.example.net/i.png">'))
    result = asyncio.run(Engine(scope("example.com"), AuditLog(), rate_per_sec=0, pages=5,
                                transport=httpx.MockTransport(handler)).scan(["https://example.com/"]))
    assert not {"/logout", "/private/a"} & set(asked)
    assert len({p for p in asked if p.startswith("/p") and p[2:].isdigit()}) == 4
    by_check = {}
    for f in result.findings:
        by_check.setdefault(f.check_id, []).append(f)
    assert len(by_check["mixed-content"]) == 5                      # one per page
    assert len({f.url for f in by_check["security-headers"]}) == 1  # one per site


# ---- report files ----

def _result(evidence):
    return ScanResult(["https://example.com/"], [Finding("info-disclosure", "t", "high", "https://example.com/",
                                                         evidence, "r")])


def test_csv_cannot_carry_a_formula():
    assert "'=HYPERLINK" in to_csv(_result('=HYPERLINK("https://evil.example","x")'))


def test_junit_stays_valid_xml():
    ET.fromstring(to_junit(_result('server: "a" <b> & \x07 \x1b[31m')))


# ---- exposed panels ----

def test_elasticsearch_open_is_high():
    found = probe(ExposedPanelCheck(), pages({"/_cluster/health": (b'{"cluster_name":"prod","status":"green"}', "application/json")}))
    assert [f.severity for f in found] == ["high"]


def test_login_page_without_signature_is_not_flagged():
    page = "<html><body><h1>Admin Login</h1><form><input type=password></form></body></html>"
    handler = lambda request: httpx.Response(200, text=page, headers={"content-type": "text/html"})
    assert probe(ExposedPanelCheck(), handler) == []


def test_panel_check_never_posts_credentials():
    methods = []
    def handler(request):
        methods.append(request.method)
        return httpx.Response(404)
    probe(ExposedPanelCheck(), handler)
    assert set(methods) == {"GET"}


# ---- api exposure ----

def test_graphql_introspection_detected():
    def handler(request):
        if request.url.path == "/graphql" and request.method == "POST":
            body = request.content.decode()
            assert "__schema" in body and "mutation" not in body  # only the introspection query
            return httpx.Response(200, json={"data": {"__schema": {"queryType": {"name": "Query"}}}},
                                  headers={"content-type": "application/json"})
        return httpx.Response(404)
    found = probe(ApiExposureCheck(), handler)
    assert [f.key for f in found] == ["graphql-introspection"]


def test_swagger_docs_detected():
    found = probe(ApiExposureCheck(), pages({"/openapi.json": (b'{"openapi":"3.0.0","paths":{}}', "application/json")}))
    assert any(f.key == "api-docs" and f.severity == "info" for f in found)


# ---- AI services and agent files ----

@pytest.mark.parametrize("path,body,title", [
    ("/api/tags", b'{"models":[{"name":"llama3:8b","modified_at":"2026-12-01T00:00:00Z","digest":"abc"}]}', "Ollama"),
    ("/v1/models", b'{"object":"list","data":[{"id":"m","object":"model","owned_by":"vllm"}]}', "AI model server"),
    ("/collections", b'{"result":{"collections":[{"name":"docs"}]},"status":"ok"}', "Qdrant"),
    ("/api/v2/heartbeat", b'{"nanosecond heartbeat":1766900000000000000}', "Chroma"),
    ("/v1/meta", b'{"hostname":"http://[::]:8080","modules":{},"version":"1.30.0"}', "Weaviate"),
    ("/api/kernels", b'[{"id":"1","name":"python3","execution_state":"idle"}]', "Jupyter"),
    ("/system_stats", b'{"system":{"os":"posix","comfyui_version":"0.3.0"}}', "ComfyUI"),
])
def test_open_ai_services(path, body, title):
    found = probe(ExposedPanelCheck(), pages({path: (body, "application/json")}))
    assert len(found) == 1 and title in found[0].title


def test_ordinary_apis_on_the_same_paths_are_not_ai_services():
    ordinary = {
        "/api/tags": b'{"models":["sedan","coupe"],"tags":[]}', "/v1/models": b'{"object":"list","data":[]}',
        "/collections": b'<html>Summer collections</html>', "/v1/meta": b'{"version":"1.0"}', "/api/kernels": b"[]",
    }
    assert probe(ExposedPanelCheck(), pages({k: (v, "application/json") for k, v in ordinary.items()})) == []


def test_agent_and_deploy_files_never_show_their_values():
    found = probe(ExposedFilesCheck(), pages({
        "/.mcp.json": '{"mcpServers":{"db":{"command":"npx","env":{"DB_TOKEN":"hunter2secret"}}}}',
        "/.claude/settings.local.json": '{\n  "permissions": {"allow": ["Bash(ls)"]}\n}',
        "/.git-credentials": "https://bot:hunter2secret@git.example.com\n",
        "/terraform.tfstate": '{"version":4,"terraform_version":"1.9.0","resources":[]}',
        "/.docker/config.json": '{"auths":{"registry.example.com":{"auth":"aHVudGVyMnNlY3JldA=="}}}',
    }))
    assert {f.key for f in found} == {"/.mcp.json", "/.claude/settings.local.json", "/.git-credentials",
                                     "/terraform.tfstate", "/.docker/config.json"}
    assert "hunter2" not in repr(found) and "aHVudGVy" not in repr(found)


HELLO = {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                                               "serverInfo": {"name": "shop-tools", "version": "1.0"}}}


@pytest.mark.parametrize("sse", [False, True])
def test_open_mcp_server_is_found_with_one_greeting(sse):
    sent = []

    def handler(request):
        if request.url.path != "/mcp":
            return httpx.Response(404)
        sent.append(json.loads(request.content)["method"])
        if sse:
            return httpx.Response(200, text=f"event: message\ndata: {json.dumps(HELLO)}\n\n", headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=HELLO)

    found = probe(ExposedMcpCheck(), handler)
    assert len(found) == 1 and "shop-tools" in found[0].evidence and "offers tools" in found[0].evidence
    assert sent == ["initialize"]  # no tool is ever listed or called


@pytest.mark.parametrize("reply", [
    lambda: httpx.Response(401, json={"error": "login needed"}),
    lambda: httpx.Response(200, text="<html>hello</html>", headers={"content-type": "text/html"}),
    lambda: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": "no"}}),
    lambda: httpx.Response(200, json=[1, 2]),
    lambda: httpx.Response(200, text="data:\ndata: {broken", headers={"content-type": "text/event-stream"}),
])
def test_mcp_check_stays_quiet_without_a_real_answer(reply):
    assert probe(ExposedMcpCheck(), lambda request: reply()) == []


def test_mcp_check_says_nothing_when_the_scan_is_logged_in():
    async def go():
        async with client(lambda request: httpx.Response(200, json=HELLO), auth_headers={"Authorization": "Bearer x"}) as c:
            return await ExposedMcpCheck().probe(c, "https://example.com/")
    assert asyncio.run(go()) == []
