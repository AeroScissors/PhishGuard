import pytest

from phishguard_detection.url_parsing import URLParseError, UnsupportedSchemeError, parse_url, parse_whatwg_ipv4


def test_basic_https():
    p = parse_url("https://Example.COM/Path?q=1#frag")
    assert p.scheme == "https"
    assert p.host == "example.com"
    assert p.path == "/Path"
    assert p.query == "q=1"
    assert p.fragment == "frag"
    assert p.normalized == "https://example.com/Path?q=1"
    assert not p.scheme_assumed


def test_missing_scheme_assumes_http():
    p = parse_url("example.com/login")
    assert p.scheme == "http"
    assert p.scheme_assumed
    assert "scheme_missing_assumed_http" in p.warnings


@pytest.mark.parametrize("url", ["javascript:alert(1)", "ftp://example.com/", "data:text/html,hi", "file:///etc/passwd", "chrome://settings"])
def test_unsupported_schemes(url):
    with pytest.raises(UnsupportedSchemeError):
        parse_url(url)


@pytest.mark.parametrize("url", ["", "   ", "http://", "https://:80/", "http://exa mple.com/", "http://a.com:99999/", "http://[::zz]/", "x" * 9000])
def test_malformed(url):
    with pytest.raises(URLParseError):
        parse_url(url)


def test_default_port_dropped_and_nonstandard_kept():
    assert parse_url("https://example.com:443/").port is None
    assert parse_url("http://example.com:80/").port is None
    p = parse_url("http://example.com:8080/")
    assert p.port == 8080
    assert p.normalized == "http://example.com:8080/"


def test_userinfo_detected_and_removed_from_normalized():
    p = parse_url("https://paypal.com:secret@evil.example/x")
    assert p.has_userinfo and p.has_password
    assert p.host == "evil.example"
    assert "secret" not in p.normalized


def test_tabs_newlines_stripped():
    p = parse_url("https://exa\tmple.com/\nlogin")
    assert p.host == "example.com"
    assert "control_characters_removed" in p.warnings


def test_backslashes_normalised():
    p = parse_url("https:\\\\evil.example\\path")
    assert p.host == "evil.example"
    assert p.path == "/path"


def test_idn_host():
    p = parse_url("https://bücher.de/")
    assert p.host == "xn--bcher-kva.de"
    assert p.host_unicode == "bücher.de"


def test_punycode_host_decoded():
    p = parse_url("https://xn--80ak6aa92e.com/")
    assert p.host_unicode == "аррӏе.com"


def test_percent_encoded_host():
    p = parse_url("http://%65xample.com/")
    assert p.host == "example.com"
    assert "percent_encoded_host" in p.warnings


def test_trailing_dot_host():
    assert parse_url("https://example.com./").host == "example.com"


@pytest.mark.parametrize(
    "host,expected,obf",
    [
        ("192.168.0.1", "192.168.0.1", False),
        ("3232235521", "192.168.0.1", True),
        ("0xC0A80001", "192.168.0.1", True),
        ("0300.0250.0.1", "192.168.0.1", True),
        ("192.168.1", "192.168.0.1", True),
        ("127.1", "127.0.0.1", True),
    ],
)
def test_whatwg_ipv4_forms(host, expected, obf):
    assert parse_whatwg_ipv4(host) == (expected, obf)


@pytest.mark.parametrize("host", ["example.com", "1.2.3.4.5", "256.1.1.1", "0x.0x.zz", "1.2.3.999"])
def test_not_ipv4(host):
    assert parse_whatwg_ipv4(host) is None


def test_ipv4_url():
    p = parse_url("http://0x7f.1/")
    assert p.host_type == "ipv4"
    assert p.host == "127.0.0.1"
    assert p.ip_obfuscated


def test_ipv6_url():
    p = parse_url("http://[2001:db8:0:0::1]:8443/x")
    assert p.host_type == "ipv6"
    assert p.host == "[2001:db8::1]"
    assert p.port == 8443


def test_underscore_hostname_tolerated():
    assert parse_url("https://my_host.example.com/").host == "my_host.example.com"


def test_non_string_rejected():
    with pytest.raises(URLParseError):
        parse_url(None)  # type: ignore[arg-type]
