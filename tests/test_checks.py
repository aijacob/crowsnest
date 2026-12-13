import httpx

from crowsnest.checks.security_headers import SecurityHeadersCheck
from crowsnest.checks.cookies import CookieSecurityCheck
from crowsnest.checks.info_disclosure import InfoDisclosureCheck


def _resp(url, headers):
    return httpx.Response(200, headers=headers, request=httpx.Request("GET", url))


def test_missing_security_headers_flagged():
    r = _resp("https://example.com/", {})
    findings = SecurityHeadersCheck().analyze("https://example.com/", r)
    titles = {f.title for f in findings}
    assert "Missing HSTS header" in titles
    assert "Missing Content-Security-Policy" in titles
    assert "No clickjacking protection" in titles


def test_present_headers_not_flagged():
    r = _resp(
        "https://example.com/",
        {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
        },
    )
    findings = SecurityHeadersCheck().analyze("https://example.com/", r)
    assert findings == []


def test_insecure_cookie_flagged():
    r = _resp("https://example.com/", {"set-cookie": "sid=abc; Path=/"})
    findings = CookieSecurityCheck().analyze("https://example.com/", r)
    assert len(findings) == 1
    assert "Secure" in findings[0].title and "HttpOnly" in findings[0].title


def test_secure_cookie_not_flagged():
    r = _resp(
        "https://example.com/",
        {"set-cookie": "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"},
    )
    assert CookieSecurityCheck().analyze("https://example.com/", r) == []


def test_version_banner_flagged():
    r = _resp("https://example.com/", {"server": "nginx/1.21.0"})
    findings = InfoDisclosureCheck().analyze("https://example.com/", r)
    assert len(findings) == 1
    assert "nginx/1.21.0" in findings[0].evidence


def test_generic_banner_not_flagged():
    r = _resp("https://example.com/", {"server": "cloudflare"})
    assert InfoDisclosureCheck().analyze("https://example.com/", r) == []
