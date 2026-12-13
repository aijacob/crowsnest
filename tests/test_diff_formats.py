import json

from crowsnest.compliance import controls_for
from crowsnest.diffing import Diff, diff, retest_new
from crowsnest.engine import ScanResult
from crowsnest.findings import Finding
from crowsnest.report import render, to_csv, to_html, to_junit


def _f(check_id="security-headers", url="https://example.com/", sev="medium", key=""):
    return Finding(check_id=check_id, title="t", severity=sev, url=url,
                   evidence="e", remediation="r", key=key)


def _dicts(*findings):
    return [f.to_dict() for f in findings]


def test_diff_new_fixed_unchanged():
    a = _f(key="a")
    b = _f(key="b")
    c = _f(key="c")
    d = diff(_dicts(a, b), _dicts(b, c))
    assert len(d.new) == 1 and d.new[0]["fingerprint"] == c.fingerprint
    assert len(d.fixed) == 1 and d.fixed[0]["fingerprint"] == a.fingerprint
    assert len(d.unchanged) == 1


def test_retest_new_filters_baseline():
    a = _f(key="a")
    b = _f(key="b")
    out = retest_new(_dicts(a), _dicts(a, b))
    assert len(out) == 1 and out[0]["fingerprint"] == b.fingerprint


def test_compliance_mapping_present():
    c = controls_for("tls-config")
    assert "pci-dss-4.0" in c and c["pci-dss-4.0"]


def test_csv_report_has_header_and_row():
    res = ScanResult(targets=["https://example.com/"], findings=[_f()])
    out = to_csv(res)
    assert out.splitlines()[0].startswith("severity,check_id")
    assert "security-headers" in out


def test_junit_report_counts_failures():
    res = ScanResult(targets=["https://example.com/"], findings=[_f(sev="high"), _f(sev="low", key="x")])
    out = to_junit(res)
    assert 'failures="1"' in out
    assert "<testsuite" in out and "</testsuite>" in out


def test_html_report_renders():
    res = ScanResult(targets=["https://example.com/"], findings=[_f(sev="high")])
    out = to_html(res)
    assert "<!doctype html>" in out
    assert "crowsnest security report" in out
    assert "high" in out


def test_render_dispatch_all_formats():
    res = ScanResult(targets=["https://example.com/"], findings=[_f()])
    for fmt in ("json", "sarif", "html", "csv", "junit"):
        assert render(res, fmt)
    # compliance is embedded in json
    assert "compliance" in json.loads(render(res, "json"))["findings"][0]
