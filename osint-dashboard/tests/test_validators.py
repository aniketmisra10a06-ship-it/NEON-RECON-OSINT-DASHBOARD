import pytest

from app.validators import InvalidTarget, parse_target


@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("  Example.COM.  ", "example.com"),
    ("HTTPS://User:pw@Sub.Example.COM:8443/a/b?c=d#frag", "sub.example.com"),
    ("*.example.com", "example.com"),
    ("xn--pple-43d.com", "xn--pple-43d.com"),
    ("example.co.uk", "example.co.uk"),
])
def test_valid_domains_are_normalised(raw, expected):
    t = parse_target(raw)
    assert (t.value, t.kind) == (expected, "domain")


@pytest.mark.parametrize("raw,expected", [
    ("8.8.8.8", "8.8.8.8"),
    ("1.1.1.1:80", "1.1.1.1"),
    ("http://9.9.9.9/", "9.9.9.9"),
    ("[2001:4860:4860::8888]:443", "2001:4860:4860::8888"),
    ("2001:4860:4860::8888", "2001:4860:4860::8888"),
])
def test_public_ips(raw, expected):
    t = parse_target(raw)
    assert (t.value, t.kind, t.ips) == (expected, "ip", [expected])


@pytest.mark.parametrize("raw", [
    "", "   ", "x", "localhost", "intranet", "foo.local", "foo.internal", "router.lan",
    "127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.9", "169.254.169.254", "0.0.0.0", "::1", "fe80::1",
    "-bad-.com", "a..com", "exa mple.com", "exa_mple.com", ("a" * 64) + ".com", "example.c0m", "example",
    "a" * 400,
])
def test_rejected_targets(raw):
    with pytest.raises(InvalidTarget):
        parse_target(raw)
