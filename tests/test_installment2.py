import zipfile

import httpx
import pytest

from crowsnest import ai, cve, notify, openapi
from crowsnest.engine import ScanResult
from crowsnest.findings import Finding
from crowsnest.mobile import analyze


# ---- OpenAPI ingest ----

def test_openapi_v3_expand():
    spec = {
        "servers": [{"url": "https://api.example.com/v1"}],
        "paths": {"/users": {}, "/users/{id}": {}, "/health": {}},
    }
    urls = openapi.expand_targets(spec)
    assert "https://api.example.com/v1/users" in urls
    assert "https://api.example.com/v1/users/1" in urls  # template filled
    assert "https://api.example.com/v1/health" in urls


def test_openapi_swagger_v2_and_base_override():
    spec = {"host": "x.example.com", "basePath": "/api", "schemes": ["https"],
            "paths": {"/ping": {}}}
    assert openapi.expand_targets(spec) == ["https://x.example.com/api/ping"]
    assert openapi.expand_targets({"paths": {"/a": {}}}, base_url="https://o.example.com") == \
        ["https://o.example.com/a"]


def test_openapi_requires_base():
    with pytest.raises(ValueError):
        openapi.expand_targets({"paths": {"/a": {}}})


# ---- CVE enrichment ----

def test_cve_match_and_enrich():
    db = cve.load_db()
    assert cve.match("nginx", "1.20.0", db)        # below fixed 1.21.0
    assert not cve.match("nginx", "1.99.0", db)     # above all fixed
    f = Finding(check_id="info-disclosure", title="banner", severity="low",
                url="https://example.com/", evidence="server: nginx/1.20.0",
                remediation="hide")
    new = cve.enrich([f], db)
    assert len(new) == 1
    assert new[0].check_id == "cve-known"
    assert "CVE-2021-23017" in new[0].evidence


def test_cve_no_match_no_findings():
    f = Finding(check_id="info-disclosure", title="b", severity="low",
                url="https://example.com/", evidence="server: cloudflare", remediation="r")
    assert cve.enrich([f], cve.load_db()) == []


# ---- AI remediation (offline) ----

def test_ai_explain_with_fake_provider():
    f = Finding(check_id="security-headers", title="Missing HSTS", severity="medium",
                url="https://example.com/", evidence="no hsts", remediation="add hsts")
    out = ai.explain_findings(ai.FakeProvider(), [f], min_severity="low")
    assert f.fingerprint in out and "Remediation" in out[f.fingerprint]


def test_ai_respects_min_severity():
    low = Finding(check_id="c", title="t", severity="low", url="https://e/", evidence="e",
                  remediation="r")
    out = ai.explain_findings(ai.FakeProvider(), [low], min_severity="high")
    assert out == {}


# ---- Notifications ----

def test_notify_build_summary():
    res = ScanResult(targets=["https://example.com/"], findings=[
        Finding(check_id="c", title="High thing", severity="high", url="https://e/",
                evidence="e", remediation="r"),
    ])
    text = notify.build_summary(res)
    assert "crowsnest scan complete" in text and "high: 1" in text


def test_notify_dispatch_uses_transport():
    res = ScanResult(targets=["https://example.com/"], findings=[])
    calls = []
    sent = notify.dispatch(res, {"slack_webhook": "https://hooks.example/x"},
                           transport=lambda url, payload: calls.append((url, payload)) or 200)
    assert sent == ["slack"] and calls and "text" in calls[0][1]


# ---- Authenticated session (client headers) ----

@pytest.mark.asyncio
async def test_scoped_client_sends_auth_headers(monkeypatch):
    from crowsnest.audit import AuditLog
    from crowsnest.http import ScopedClient
    from crowsnest.scope import Scope

    scope = Scope(hosts={"example.com"})
    scope._resolver = staticmethod(lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    seen = {}

    async def fake_request(self, method, url, **kw):
        seen["auth"] = self.headers.get("authorization")
        return httpx.Response(200, request=httpx.Request(method, url))

    client = ScopedClient(scope, AuditLog(), auth_headers={"Authorization": "Bearer t0ken"})
    monkeypatch.setattr(type(client._client), "request", fake_request)
    await client.get("https://example.com/")
    await client._client.aclose()
    assert seen["auth"] == "Bearer t0ken"


# ---- Mobile static analysis ----

def test_mobile_apk_secret_and_debuggable(tmp_path):
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest-readable.xml", '<app android:debuggable="true"/>')
        z.writestr("assets/config.json", '{"api_key": "AKIAIOSFODNN7EXAMPLE1"}')
        z.writestr("res/values/strings.xml", "<string>http://insecure.example.com</string>")
    findings = analyze(apk)
    ids = {f.check_id for f in findings}
    assert "mobile-debuggable" in ids
    assert "mobile-secret" in ids
    assert "mobile-cleartext" in ids


def test_mobile_ios_ats_plist(tmp_path):
    import plistlib
    plist = tmp_path / "Info.plist"
    plist.write_bytes(plistlib.dumps({"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}))
    findings = analyze(plist)
    assert any(f.check_id == "mobile-ats" for f in findings)
