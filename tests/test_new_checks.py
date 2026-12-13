from datetime import datetime, timezone

import httpx
import pytest

from crowsnest.checks.mixed_content import MixedContentCheck
from crowsnest.checks.sri import SubresourceIntegrityCheck
from crowsnest.checks.dir_listing import DirectoryListingCheck
from crowsnest.checks.cache_control import CacheControlCheck
from crowsnest.checks.open_redirect import OpenRedirectCheck
from crowsnest.checks.tls_config import evaluate


def _html_resp(url, body, headers=None):
    h = {"content-type": "text/html; charset=utf-8"}
    h.update(headers or {})
    return httpx.Response(200, headers=h, content=body.encode(), request=httpx.Request("GET", url))


def test_mixed_content_flagged():
    body = '<img src="http://cdn.example/x.png"><script src="https://ok/x.js"></script>'
    f = MixedContentCheck().analyze("https://example.com/", _html_resp("https://example.com/", body))
    assert len(f) == 1 and "plaintext" in f[0].evidence


def test_mixed_content_clean_https():
    body = '<img src="https://cdn.example/x.png">'
    assert MixedContentCheck().analyze("https://example.com/", _html_resp("https://example.com/", body)) == []


def test_sri_missing_on_cross_origin():
    body = '<script src="https://cdn.other.com/lib.js"></script>'
    f = SubresourceIntegrityCheck().analyze("https://example.com/", _html_resp("https://example.com/", body))
    assert len(f) == 1


def test_sri_present_or_same_origin_ok():
    body = (
        '<script src="https://cdn.other.com/a.js" integrity="sha384-x"></script>'
        '<script src="/local.js"></script>'
    )
    assert SubresourceIntegrityCheck().analyze("https://example.com/", _html_resp("https://example.com/", body)) == []


def test_directory_listing_flagged():
    body = "<html><title>Index of /files</title><a>Parent Directory</a></html>"
    f = DirectoryListingCheck().analyze("https://example.com/files/", _html_resp("https://example.com/files/", body))
    assert len(f) == 1


def test_cache_control_cookie_without_no_store():
    r = httpx.Response(200, headers={"set-cookie": "sid=1", "cache-control": "public"},
                       request=httpx.Request("GET", "https://example.com/"))
    f = CacheControlCheck().analyze("https://example.com/", r)
    assert len(f) == 1


def test_cache_control_no_store_ok():
    r = httpx.Response(200, headers={"set-cookie": "sid=1", "cache-control": "no-store"},
                       request=httpx.Request("GET", "https://example.com/"))
    assert CacheControlCheck().analyze("https://example.com/", r) == []


class _FakeClient:
    """Minimal stand-in for ScopedClient for active-check unit tests."""
    def __init__(self, response):
        self._response = response
        self.requested = []

    async def get(self, url, follow=True, **kw):
        self.requested.append(url)
        return self._response


@pytest.mark.asyncio
async def test_open_redirect_detected():
    probe = "https://crowsnest-redirect-probe.example/"
    resp = httpx.Response(302, headers={"location": probe},
                          request=httpx.Request("GET", "https://example.com/go?next=x"))
    client = _FakeClient(resp)
    f = await OpenRedirectCheck().probe(client, "https://example.com/go?next=/home")
    assert len(f) == 1 and f[0].severity == "high"
    assert "crowsnest-redirect-probe.example" in client.requested[0]


@pytest.mark.asyncio
async def test_open_redirect_ignores_non_redirect_params():
    resp = httpx.Response(200, request=httpx.Request("GET", "https://example.com/?q=1"))
    f = await OpenRedirectCheck().probe(_FakeClient(resp), "https://example.com/?q=search")
    assert f == []


def test_tls_evaluate_weak_protocol_and_expiry():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    cert = {"notAfter": "Jan 5 00:00:00 2027 GMT"}
    f = evaluate("https://example.com/", "TLSv1", cert, None, now)
    titles = {x.title for x in f}
    assert "Weak TLS protocol TLSv1" in titles
    assert "TLS certificate expiring soon" in titles


def test_tls_evaluate_expired_and_invalid():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    cert = {"notAfter": "Jan 5 00:00:00 2026 GMT"}
    f = evaluate("https://example.com/", "TLSv1.3", cert, "hostname mismatch", now)
    titles = {x.title for x in f}
    assert "Invalid TLS certificate" in titles
    assert "Expired TLS certificate" in titles


def test_tls_evaluate_clean():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    cert = {"notAfter": "Jan 1 00:00:00 2029 GMT"}
    assert evaluate("https://example.com/", "TLSv1.3", cert, None, now) == []
