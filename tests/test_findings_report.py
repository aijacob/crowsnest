import json

from crowsnest.engine import ScanResult
from crowsnest.findings import Finding, dedupe, normalize_url
from crowsnest.report import to_json, to_sarif


def _f(check_id="c", url="https://example.com/", sev="medium", key=""):
    return Finding(
        check_id=check_id, title="t", severity=sev, url=url,
        evidence="e", remediation="r", key=key,
    )


def test_fingerprint_stable_and_normalized():
    a = _f(url="https://example.com:443/")
    b = _f(url="https://example.com/")
    assert a.fingerprint == b.fingerprint


def test_normalize_strips_default_port_and_fragment():
    assert normalize_url("https://example.com:443/x#frag") == "https://example.com/x"


def test_dedupe_collapses_and_sorts_by_severity():
    findings = [_f(sev="low"), _f(sev="low"), _f(sev="critical", key="k2")]
    out = dedupe(findings)
    assert len(out) == 2
    assert out[0].severity == "critical"  # highest first


def test_invalid_severity_rejected():
    try:
        _f(sev="bogus")
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_json_report_shape():
    res = ScanResult(targets=["https://example.com/"], findings=[_f()])
    doc = json.loads(to_json(res))
    assert doc["tool"] == "crowsnest"
    assert doc["summary"]["total"] == 1
    assert doc["findings"][0]["fingerprint"]


def test_sarif_report_shape():
    res = ScanResult(targets=["https://example.com/"], findings=[_f(sev="high")])
    doc = json.loads(to_sarif(res))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "crowsnest"
    assert run["results"][0]["level"] == "error"
