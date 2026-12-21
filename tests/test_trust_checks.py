"""Checks drawn from a real support desk review: inline SVG uploads, text from
the URL on sign-in pages, leaked bot tokens and a CSP open to any host."""

import httpx
import pytest

from crowsnest.checks.active_content import InlineActiveContentCheck
from crowsnest.checks.exposed_token import ExposedTokenCheck
from crowsnest.checks.security_headers import SecurityHeadersCheck
from crowsnest.checks.url_text import UrlTextReflectionCheck
from crowsnest.compliance import controls_for


def _resp(url, headers=None, body=b"", status=200):
    return httpx.Response(status, headers=headers or {}, content=body, request=httpx.Request("GET", url))


def test_svg_upload_served_inline_is_flagged_with_the_type_quirk():
    url = "https://app.example/files/abc/logo.svg"
    f = InlineActiveContentCheck().analyze(url, _resp(url, {"content-type": "image/svg+xml; charset=utf-8"}))
    assert len(f) == 1 and f[0].severity == "medium"
    assert "parameters or mixed case" in f[0].evidence


def test_svg_as_attachment_or_sandboxed_is_fine():
    url = "https://app.example/files/abc/logo.svg"
    check = InlineActiveContentCheck()
    assert check.analyze(url, _resp(url, {"content-type": "image/svg+xml", "content-disposition": "attachment"})) == []
    assert check.analyze(url, _resp(url, {"content-type": "image/svg+xml", "content-security-policy": "default-src 'none'; sandbox"})) == []
    assert check.analyze(url, _resp(url, {"content-type": "image/png"})) == []


def test_html_pages_of_the_site_are_not_uploads():
    url = "https://app.example/settings"
    assert InlineActiveContentCheck().analyze(url, _resp(url, {"content-type": "text/html"})) == []
    up = "https://app.example/uploads/page.html"
    assert len(InlineActiveContentCheck().analyze(up, _resp(up, {"content-type": "text/html"}))) == 1


class _EchoClient:
    """Returns the requested query back inside an HTML page, like a page that shows ?error=."""

    def __init__(self, echo=True):
        self.echo = echo
        self.requested = []

    async def get(self, url, follow=True, **kw):
        self.requested.append(url)
        body = f"<p class=error>{httpx.URL(url).params.get('error', '')}</p>" if self.echo else "<p>Sign in</p>"
        return _resp(url, {"content-type": "text/html; charset=utf-8"}, body.encode())


@pytest.mark.asyncio
async def test_message_from_url_is_reported():
    client = _EchoClient()
    f = await UrlTextReflectionCheck().probe(client, "https://app.example/login?error=expired")
    assert len(f) == 1 and f[0].severity == "low"
    assert "crowsnest-text-probe-" in client.requested[0]


@pytest.mark.asyncio
async def test_only_existing_message_params_are_touched():
    client = _EchoClient()
    assert await UrlTextReflectionCheck().probe(client, "https://app.example/search?q=hello") == []
    assert client.requested == []
    quiet = _EchoClient(echo=False)
    assert await UrlTextReflectionCheck().probe(quiet, "https://app.example/login?error=x") == []


def test_telegram_token_in_a_page_is_masked_in_evidence():
    token = "123456789:AAH" + "x" * 32
    url = "https://app.example/admin/error"
    body = f"Post \"https://api.telegram.org/bot{token}/sendMessage\": dial tcp: i/o timeout".encode()
    f = ExposedTokenCheck().analyze(url, _resp(url, {"content-type": "text/html"}, body))
    assert len(f) == 1 and f[0].severity == "high"
    assert token not in f[0].evidence and "masked" in f[0].evidence
    assert ExposedTokenCheck().analyze(url, _resp(url, {"content-type": "image/png"}, body)) == []


def test_csp_connect_src_wildcards():
    url = "https://app.example/"
    loose = _resp(url, {"content-security-policy": "default-src 'self'; connect-src 'self' ws: wss:"})
    titles = [x.title for x in SecurityHeadersCheck().analyze(url, loose)]
    assert "CSP lets scripts connect to any host" in titles
    tight = _resp(url, {"content-security-policy": "default-src 'self'; connect-src 'self'"})
    assert "CSP lets scripts connect to any host" not in [x.title for x in SecurityHeadersCheck().analyze(url, tight)]


def test_new_checks_have_compliance_mappings():
    for cid in ("inline-active-content", "url-text-reflection", "exposed-token"):
        assert controls_for(cid), cid
