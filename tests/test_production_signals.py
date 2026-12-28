"""What a live site shows about caching, monitoring pages, delivery and DNS redundancy."""

import asyncio
import json
import socket

import httpx
import pytest

from crowsnest.audit import AuditLog
from crowsnest.checks import REGISTRY, delivery
from crowsnest.checks.cache_control import CacheControlCheck
from crowsnest.checks.exposed_panel import ExposedPanelCheck
from crowsnest.compliance import controls_for
from crowsnest.http import ScopedClient
from crowsnest.scope import Scope
from crowsnest.surface.discover import Host
from crowsnest.surface.plain import why
from crowsnest.surface.posture import Verdict, _origin

URL = "https://example.com/"


def reply(headers=(), request=None, body="<html></html>"):
    pairs = [("content-type", "text/html"), *headers]
    return httpx.Response(200, headers=pairs, text=body, request=httpx.Request("GET", URL, headers=request))


def cache(headers=(), request=None):
    return [(f.key, f.severity) for f in CacheControlCheck().analyze(URL, reply(headers, request))]


def scope():
    s = Scope(hosts={"example.com"})
    s.resolver = lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))]
    return s


def probe(check, handler):
    async def go():
        async with ScopedClient(scope(), AuditLog(), rate_per_sec=0, transport=httpx.MockTransport(handler)) as c:
            return await check.probe(c, URL)
    return asyncio.run(go())


# ---- caches ----
def test_login_cookie_in_a_shared_cache():
    session = ("set-cookie", "session_id=abc; Secure")
    assert cache([session, ("cache-control", "public, s-maxage=60")]) == [("login-cookie-shared", "high")]
    assert cache([session, ("cf-cache-status", "HIT")]) == [("login-cookie-shared", "high")]
    assert cache([session, ("x-cache", "Miss from cloudfront"), ("cache-control", "private, no-cache")]) == []
    assert cache([session, ("cache-control", "no-store")]) == []


def test_a_language_cookie_is_not_a_login():
    assert cache([("set-cookie", "lang=ar"), ("cache-control", "public, max-age=60")]) == [("cacheable", "low")]


def test_signed_in_page_marked_as_public():
    login = {"authorization": "Bearer x"}
    assert cache([("cache-control", "public, max-age=600")], login) == [("signed-in-public", "medium")]
    assert cache([("cache-control", "private, max-age=600")], login) == []
    assert cache([("cache-control", "public, max-age=600")]) == []


# ---- monitoring pages ----
@pytest.mark.parametrize("path,body,severity", [
    ("/metrics", "# HELP http_requests_total Total\n# TYPE http_requests_total counter\n", "low"),
    ("/debug/pprof/", "<html>Types of profiles available:", "medium"),
    ("/debug/vars", '{\n"cmdline": ["./app"],\n"memstats": {}}', "medium"),
    ("/api/v1/status/config", '{"status":"success","data":{"yaml":"global:"}}', "high"),
    ("/admin/queues", "<html><title>Bull Dashboard</title>", "high"),
    ("/telescope/requests", "<html><title>Telescope - Shop</title>", "critical"),
    ("/flower/", "<html><title>Flower</title>", "high"),
    ("/health", '{"status":"ok","hostname":"app-7f9","memoryUsage":{"heapUsed":1}}', "low"),
])
def test_monitoring_pages(path, body, severity):
    found = probe(ExposedPanelCheck(), lambda r: httpx.Response(200 if r.url.path == path else 404, text=body))
    assert [(f.key, f.severity) for f in found] == [(path, severity)]


def test_a_plain_health_check_and_a_catch_all_page_are_fine():
    ok = '{"status":"ok","uptime":123,"version":"1.4.2"}'
    assert probe(ExposedPanelCheck(), lambda r: httpx.Response(200, text=ok)) == []
    page = "<html><title>Shop</title><p>metrics, health, telescope and flower deals</p></html>"
    assert probe(ExposedPanelCheck(), lambda r: httpx.Response(200, text=page)) == []


# ---- delivery ----
def site(pages):
    def handler(r):
        body, headers = pages.get(r.url.path, ("", {}))
        return httpx.Response(200 if r.url.path in pages else 404, content=body, headers=headers)
    return handler


def deliver(monkeypatch, pages, alpn="h2"):
    monkeypatch.setattr(delivery, "_alpn", lambda *a: alpn)
    return [f.key for f in probe(delivery.DeliveryCheck(), site(pages))]


HTML = {"content-type": "text/html"}


def test_delivery(monkeypatch):
    big = b"<html>" + b"a" * 30_000
    assert deliver(monkeypatch, {"/": (big, HTML)}) == ["uncompressed"]
    assert deliver(monkeypatch, {"/": (b"<html>small", HTML)}) == []
    assert deliver(monkeypatch, {"/": (b"<html>", HTML)}, "http/1.1") == ["http1"]
    assert deliver(monkeypatch, {"/": (b"<html>", HTML)}, None) == []
    assert deliver(monkeypatch, {"/": (b"<html>", {**HTML, "alt-svc": 'h3=":443"; ma=86400'})}, "http/1.1") == []


def test_compression_is_read_before_it_is_removed(monkeypatch):
    import gzip
    packed = gzip.compress(b"<html>" + b"a" * 30_000)
    assert deliver(monkeypatch, {"/": (packed, {**HTML, "content-encoding": "gzip"})}) == []


def test_files_with_a_hash_should_be_kept(monkeypatch):
    page = b'<html><script src="/assets/index-B3xK9a2f.js"></script><link href="/theme.css">'
    asset = "/assets/index-B3xK9a2f.js"
    assert deliver(monkeypatch, {"/": (page, HTML), asset: (b"x", {})}) == ["static-not-cached"]
    kept = {"cache-control": "public, max-age=31536000, immutable"}
    assert deliver(monkeypatch, {"/": (page, HTML), asset: (b"x", kept)}) == []
    plain = b'<html><script src="/theme.js"></script><script src="https://cdn.test/a-B3xK9a2f.js"></script>'
    assert deliver(monkeypatch, {"/": (plain, HTML), "/theme.js": (b"x", {})}) == []


def test_alpn_against_a_closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        assert delivery._alpn("localhost", s.getsockname()[1], "127.0.0.1") is None


# ---- the server behind the CDN ----
def host(name, network, **kw):
    return Host(name=name, state="live", ips=["93.184.216.34"], networks=[network], **kw)


def origin(*hosts):
    v = Verdict()
    _origin(list(hosts), "example.com", v)
    return [f.evidence for f in v.findings]


def test_server_behind_the_cdn():
    front = host("example.com", "AS13335 CLOUDFLARENET, US")
    vps = "AS47583 AS-HOSTINGER, CY"
    found = origin(front, host("origin.example.com", vps), host("cpanel.example.com", vps), host("shop.example.com", vps))
    assert len(found) == 1 and "origin.example.com, cpanel.example.com" in found[0] and "shop" not in found[0]
    assert origin(front, host("origin.example.com", "AS13335 CLOUDFLARENET, US")) == []
    assert origin(host("example.com", vps), host("origin.example.com", vps)) == []
    assert origin(front, host("origin.example.com", vps, provider_kind="saas")) == []


def test_every_new_id_is_explained():
    for check in ("delivery", "dns-redundancy", "origin-exposed"):
        assert why(check) and controls_for(check)
    assert "delivery" in REGISTRY and json.dumps(controls_for("delivery"))
