from __future__ import annotations

import csv
import io
import ipaddress
import json
import socket
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import httpcore

USER_AGENT = "PhishGuard-feed-sync/0.1 (self-hosted)"
DEFAULT_TIMEOUT = 30.0
MAX_ENTRIES = 500_000
FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"


class FeedFetchError(RuntimeError):
    pass


class FeedParseError(ValueError):
    pass


class PublicNetworkBackend(httpcore.SyncBackend):
    """Resolve once, validate all answers, and connect to a numeric address.

    HTTPcore still performs TLS using the original hostname (SNI and certificate
    verification). No environment proxy may bypass this connection guard.
    """

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise FeedFetchError("feed host could not be resolved") from exc
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
        if not addresses or any(not ipaddress.ip_address(addr).is_global for addr in addresses):
            raise FeedFetchError("feed host resolves to a private or reserved address")
        last_error = None
        for address in addresses:
            try:
                return super().connect_tcp(address, port, timeout=timeout,
                                           local_address=local_address, socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_error = exc
        raise last_error


class PublicHTTPTransport(httpx.HTTPTransport):
    def __init__(self):
        super().__init__(trust_env=False)
        self._pool.close()
        # HTTPX exposes no network-backend constructor parameter. Keep this
        # adapter small and regression-tested against the pinned dependencies.
        self._pool = httpcore.ConnectionPool(ssl_context=ssl.create_default_context(),
                                            network_backend=PublicNetworkBackend())


@dataclass
class FeedResult:
    urls: list[str]
    skipped: int = 0
    notes: list[str] = field(default_factory=list)


def _valid_feed_url(line: str) -> bool:
    if len(line) > 2048 or not line.lower().startswith(("http://", "https://")):
        return False
    try:
        parts = urlsplit(line)
    except ValueError:
        return False
    return bool(parts.hostname)


class FeedProvider:
    name = "base"
    default_url = ""
    attribution = ""
    requires_key = False

    def build_url(self, configured_url: str, api_key: str = "") -> str:
        return configured_url or self.default_url

    def parse(self, content: bytes) -> FeedResult:
        raise NotImplementedError

    def fetch(self, url: str, *, max_bytes: int, timeout: float = DEFAULT_TIMEOUT,
              transport: httpx.BaseTransport | None = None) -> bytes:
        """Download a feed over https with a size cap.

        Every request, including redirects, must be https and must resolve
        only to public addresses, so a feed URL cannot be used to reach
        internal services. (A custom transport, used by tests, skips DNS.)
        """
        def guard(request: httpx.Request) -> None:
            check_public_https(str(request.url), resolve=False)

        guard(httpx.Request("GET", url))
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True, max_redirects=3,
                              transport=transport if transport is not None else PublicHTTPTransport(), trust_env=False,
                              headers={"User-Agent": USER_AGENT}, event_hooks={"request": [guard]}) as client:
                with client.stream("GET", url) as resp:
                    if resp.status_code != 200:
                        raise FeedFetchError(f"feed returned HTTP {resp.status_code}")
                    chunks, total = [], 0
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            raise FeedFetchError("feed is larger than the configured maximum size")
                        chunks.append(chunk)
                    return b"".join(chunks)
        except httpx.HTTPError as exc:
            raise FeedFetchError(f"feed download failed: {exc.__class__.__name__}") from exc


def check_public_https(url: str, *, resolve: bool = True) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise FeedFetchError("feed URLs must use https")
    host = parts.hostname
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        addresses = [literal]
    elif resolve:
        try:
            infos = socket.getaddrinfo(host, parts.port or 443, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise FeedFetchError("feed host could not be resolved") from exc
        addresses = [ipaddress.ip_address(i[4][0]) for i in infos]
    else:
        addresses = []
    for addr in addresses:
        if not addr.is_global:
            raise FeedFetchError("feed host resolves to a private or reserved address")


class URLListProvider(FeedProvider):
    """Plain text, one URL per line. Lines starting with '#' are comments."""

    name = "url_list"
    attribution = "Custom URL list configured by the administrator"

    def parse(self, content: bytes) -> FeedResult:
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FeedParseError("feed is not valid UTF-8 text") from exc
        urls, skipped = [], 0
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if _valid_feed_url(line):
                urls.append(line)
            else:
                skipped += 1
            if len(urls) >= MAX_ENTRIES:
                break
        return FeedResult(urls=urls, skipped=skipped)


class OpenPhishProvider(URLListProvider):
    name = "openphish"
    default_url = "https://openphish.com/feed.txt"
    attribution = "OpenPhish Community Feed (openphish.com). Use is subject to OpenPhish's terms."


class PhishTankProvider(FeedProvider):
    """PhishTank verified online database (JSON or CSV). Requires an
    application key; PhishTank's registration and terms apply."""

    name = "phishtank"
    default_url = "https://data.phishtank.com/data/{app_key}/online-valid.json"
    attribution = "PhishTank (phishtank.org), operated by Cisco Talos. Use is subject to PhishTank's terms."
    requires_key = True

    def build_url(self, configured_url: str, api_key: str = "") -> str:
        template = configured_url or self.default_url
        if "{app_key}" in template:
            if not api_key:
                raise FeedFetchError("PhishTank requires PHISHGUARD_PHISHTANK_APP_KEY to be set")
            return template.replace("{app_key}", api_key)
        return template

    def parse(self, content: bytes) -> FeedResult:
        stripped = content.lstrip()
        if stripped[:1] in (b"[", b"{"):
            try:
                data = json.loads(content.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise FeedParseError("PhishTank JSON is invalid") from exc
            if isinstance(data, dict):
                data = data.get("entries") or data.get("data") or []
            if not isinstance(data, list):
                raise FeedParseError("PhishTank JSON must be a list of entries")
            rows = data
        else:
            try:
                rows = list(csv.DictReader(io.StringIO(content.decode("utf-8"))))
            except (UnicodeDecodeError, csv.Error) as exc:
                raise FeedParseError("PhishTank CSV is invalid") from exc
        urls, skipped = [], 0
        for row in rows:
            if not isinstance(row, dict):
                skipped += 1
                continue
            url = str(row.get("url", "")).strip()
            verified = str(row.get("verified", "yes")).lower() in ("yes", "true", "1")
            online = str(row.get("online", "yes")).lower() in ("yes", "true", "1")
            if verified and online and _valid_feed_url(url):
                urls.append(url)
            else:
                skipped += 1
            if len(urls) >= MAX_ENTRIES:
                break
        return FeedResult(urls=urls, skipped=skipped)


class FixtureProvider(URLListProvider):
    """Reads a bundled local fixture file. For offline testing only: entries
    are synthetic and use reserved domains, never real threat data."""

    name = "fixture"
    attribution = "LOCAL TEST FIXTURE - synthetic entries on reserved domains, not real threat intelligence"

    def fetch(self, url: str, *, max_bytes: int, timeout: float = DEFAULT_TIMEOUT, transport=None) -> bytes:
        name = url.removeprefix("fixture://")
        if "/" in name or "\\" in name or ".." in name:
            raise FeedFetchError("invalid fixture name")
        path = FIXTURE_DIR / name
        if not path.is_file():
            raise FeedFetchError(f"fixture {name} not found")
        data = path.read_bytes()
        if len(data) > max_bytes:
            raise FeedFetchError("fixture too large")
        return data


PROVIDERS: dict[str, FeedProvider] = {p.name: p for p in (OpenPhishProvider(), PhishTankProvider(), URLListProvider(), FixtureProvider())}


def get_provider(name: str) -> FeedProvider:
    try:
        return PROVIDERS[name]
    except KeyError as exc:
        raise FeedParseError(f"unknown feed provider {name}") from exc
