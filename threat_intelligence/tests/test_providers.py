"""Threat-feed parsers, tested with local synthetic data only."""

from __future__ import annotations

import json

import httpx
import pytest

from phishguard_ti.providers import (
    PROVIDERS,
    FeedFetchError,
    FeedParseError,
    FixtureProvider,
    OpenPhishProvider,
    PhishTankProvider,
)


def test_url_list_parsing_skips_comments_and_invalid():
    content = b"# comment\nhttps://a.phish.test/x\n\nnot a url\nftp://b.test/\nhttp://c.phish.test/y\n"
    result = OpenPhishProvider().parse(content)
    assert result.urls == ["https://a.phish.test/x", "http://c.phish.test/y"]
    assert result.skipped == 2


def test_phishtank_json_keeps_verified_online_only():
    rows = [
        {"url": "https://a.phish.test/", "verified": "yes", "online": "yes"},
        {"url": "https://b.phish.test/", "verified": "no", "online": "yes"},
        {"url": "https://c.phish.test/", "verified": "yes", "online": "no"},
        "garbage",
    ]
    result = PhishTankProvider().parse(json.dumps(rows).encode())
    assert result.urls == ["https://a.phish.test/"]
    assert result.skipped == 3


def test_phishtank_csv():
    content = b"phish_id,url,verified,online\n1,https://a.phish.test/,yes,yes\n2,https://b.phish.test/,no,yes\n"
    assert PhishTankProvider().parse(content).urls == ["https://a.phish.test/"]


def test_phishtank_invalid_json():
    with pytest.raises(FeedParseError):
        PhishTankProvider().parse(b"[{broken")


def test_phishtank_requires_key():
    with pytest.raises(FeedFetchError):
        PhishTankProvider().build_url("", "")
    assert "KEY123" in PhishTankProvider().build_url("", "KEY123")


def test_fixture_provider_offline():
    p = FixtureProvider()
    data = p.fetch("fixture://sample_feed.txt", max_bytes=10_000)
    result = p.parse(data)
    assert len(result.urls) == 4  # includes one duplicate; dedupe happens on import
    assert all(".test/" in u or ".example/" in u for u in result.urls)
    with pytest.raises(FeedFetchError):
        p.fetch("fixture://../../etc/passwd", max_bytes=10_000)


def test_http_errors_become_feed_errors():
    with pytest.raises(FeedFetchError):
        OpenPhishProvider().fetch("https://feeds.example.com/x", max_bytes=100,
                                  transport=httpx.MockTransport(lambda r: httpx.Response(500)))


def test_every_provider_has_attribution():
    for p in PROVIDERS.values():
        assert p.attribution


def test_download_connects_only_to_validated_numeric_address(monkeypatch):
    """A second DNS lookup must not choose a different (internal) destination."""
    import socket
    import httpcore

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.215.14", 443))])
    connected = []
    tls_names = []

    class TLSStream(httpcore.MockStream):
        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            assert ssl_context.check_hostname is True
            assert ssl_context.verify_mode != 0
            tls_names.append(server_hostname)
            return self

    def connect(self, host, port, **kwargs):
        connected.append(host)
        assert host == "93.184.215.14", "connection must use the validated IP, not resolve the hostname again"
        return TLSStream([b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"])

    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", connect)
    assert OpenPhishProvider().fetch("https://feeds.example.com/x", max_bytes=100) == b"ok"
    assert connected == ["93.184.215.14"]
    assert tls_names == ["feeds.example.com"]


def test_redirect_to_private_address_is_refused():
    transport = httpx.MockTransport(lambda r: httpx.Response(302, headers={"location": "https://127.0.0.1/private"}))
    with pytest.raises(FeedFetchError, match="private or reserved"):
        OpenPhishProvider().fetch("https://feeds.example.com/x", max_bytes=100, transport=transport)


def test_mixed_public_private_dns_answers_never_connect(monkeypatch):
    import socket
    import httpcore
    from phishguard_ti.providers import PublicNetworkBackend

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 443))
        for address in ("93.184.215.14", "127.0.0.1")])
    def unexpected_connect(*args, **kwargs):
        pytest.fail("no connection may start when any answer is private")
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", unexpected_connect)
    with pytest.raises(FeedFetchError, match="private or reserved"):
        PublicNetworkBackend().connect_tcp("feeds.example.com", 443)
