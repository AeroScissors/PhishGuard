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
