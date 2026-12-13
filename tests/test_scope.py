import pytest

from crowsnest.scope import Scope, ScopeError


def _public_resolver(host, *a, **k):
    # pretend everything resolves to a public IP
    return [(2, 1, 6, "", ("93.184.216.34", 0))]


def _private_resolver(host, *a, **k):
    return [(2, 1, 6, "", ("10.0.0.5", 0))]


def _metadata_resolver(host, *a, **k):
    return [(2, 1, 6, "", ("169.254.169.254", 0))]


def make_scope(hosts, resolver, allow_private=False):
    s = Scope(hosts=set(hosts), allow_private=allow_private)
    s._resolver = staticmethod(resolver)
    return s


def test_in_scope_public_ok():
    s = make_scope(["example.com"], _public_resolver)
    s.check("https://example.com/path")  # no raise


def test_out_of_scope_rejected():
    s = make_scope(["example.com"], _public_resolver)
    with pytest.raises(ScopeError):
        s.check("https://evil.com/")


def test_wildcard_matches_subdomain_only():
    s = make_scope(["*.example.com"], _public_resolver)
    s.check("https://api.example.com/")
    with pytest.raises(ScopeError):
        s.check("https://example.com/")  # apex not covered by *.


def test_private_ip_blocked_by_default():
    s = make_scope(["internal.example.com"], _private_resolver)
    with pytest.raises(ScopeError):
        s.check("https://internal.example.com/")


def test_metadata_ip_blocked():
    s = make_scope(["meta.example.com"], _metadata_resolver)
    with pytest.raises(ScopeError):
        s.check("https://meta.example.com/")


def test_private_allowed_when_opted_in():
    s = make_scope(["internal.example.com"], _private_resolver, allow_private=True)
    s.check("https://internal.example.com/")  # no raise


def test_non_http_scheme_rejected():
    s = make_scope(["example.com"], _public_resolver)
    with pytest.raises(ScopeError):
        s.check("ftp://example.com/")
