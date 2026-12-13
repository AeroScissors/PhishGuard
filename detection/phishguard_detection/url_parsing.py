"""Defensive URL parsing.

The parser follows the parts of the WHATWG URL standard that matter for
phishing analysis (tab/newline stripping, backslash handling, numeric IPv4
forms, percent-decoded hosts, IDNA) while never resolving or fetching
anything.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

import idna

MAX_URL_LENGTH = 8192
SUPPORTED_SCHEMES = ("http", "https")
DEFAULT_PORTS = {"http": 80, "https": 443}

_STRIP_CHARS = re.compile(r"[\t\n\r]")
_C0_OR_SPACE = "".join(chr(c) for c in range(0x21)) + "\x7f"
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")
_FORBIDDEN_HOST_CHARS = set(" #%/:<>?@[\\]^|")


class URLParseError(ValueError):
    """The input cannot be interpreted as a URL."""


class UnsupportedSchemeError(URLParseError):
    """The URL uses a scheme other than http or https."""


@dataclass(frozen=True)
class ParsedURL:
    original: str
    scheme: str
    scheme_assumed: bool
    host: str  # ASCII, lower-case, punycode form ("" never happens: parse fails)
    host_unicode: str
    host_type: str  # "domain" | "ipv4" | "ipv6"
    ip_obfuscated: bool
    port: int | None
    explicit_port: bool
    path: str
    query: str
    fragment: str
    has_userinfo: bool
    has_password: bool
    normalized: str  # scheme://host[:port]/path?query — no userinfo, no fragment
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def effective_port(self) -> int:
        return self.port if self.port is not None else DEFAULT_PORTS[self.scheme]


def _parse_ipv4_number(part: str) -> int | None:
    if part == "":
        return None
    try:
        if part[:2].lower() == "0x":
            return int(part[2:] or "0", 16)
        if len(part) > 1 and part[0] == "0":
            return int(part[1:], 8)
        return int(part, 10)
    except ValueError:
        return None


def parse_whatwg_ipv4(host: str) -> tuple[str, bool] | None:
    """Return (dotted_quad, obfuscated) if the host is an IPv4 address in any
    notation a browser would accept (decimal, octal, hex, 1-4 parts).
    """
    parts = host.split(".")
    if parts and parts[-1] == "":
        parts = parts[:-1]
    if not 1 <= len(parts) <= 4:
        return None
    numbers = []
    for p in parts:
        n = _parse_ipv4_number(p)
        if n is None:
            return None
        numbers.append(n)
    for n in numbers[:-1]:
        if n > 255:
            return None
    if numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = numbers[-1]
    for i, n in enumerate(numbers[:-1]):
        value += n * 256 ** (3 - i)
    dotted = str(ipaddress.IPv4Address(value))
    obfuscated = dotted != ".".join(parts)
    return dotted, obfuscated


def _to_ascii_host(host: str) -> tuple[str, str]:
    """Return (ascii_host, unicode_host) using UTS-46 processing."""
    host = host.rstrip(".")
    if not host:
        raise URLParseError("empty host")
    try:
        ascii_host = idna.encode(host, uts46=True, transitional=False).decode("ascii")
    except idna.IDNAError as exc:
        # Fall back to a lenient lower-case form for purely ASCII hosts that are
        # not valid IDNA (e.g. underscores), which browsers still accept.
        if host.isascii() and not (set(host) & _FORBIDDEN_HOST_CHARS):
            ascii_host = host.lower()
        else:
            raise URLParseError(f"invalid internationalised host: {exc}") from exc
    try:
        unicode_host = idna.decode(ascii_host)
    except idna.IDNAError:
        unicode_host = ascii_host
    return ascii_host.lower(), unicode_host


def parse_url(raw: str) -> ParsedURL:
    if not isinstance(raw, str):
        raise URLParseError("URL must be a string")
    warnings: list[str] = []
    if len(raw) > MAX_URL_LENGTH:
        raise URLParseError("URL exceeds maximum supported length")
    text = raw.strip(_C0_OR_SPACE)
    if _STRIP_CHARS.search(text):
        warnings.append("control_characters_removed")
        text = _STRIP_CHARS.sub("", text)
    if not text:
        raise URLParseError("empty URL")

    scheme_assumed = False
    m = _SCHEME_RE.match(text)
    if m and text[m.end():m.end() + 2] in ("//", "\\\\", "/\\", "\\/"):
        scheme = m.group(1).lower()
    elif m and m.group(1).lower() not in SUPPORTED_SCHEMES and not re.match(r"^[^:]+:\d+", text):
        raise UnsupportedSchemeError(f"unsupported scheme: {m.group(1).lower()}")
    else:
        scheme = "http"
        scheme_assumed = True
        text = "http://" + text.lstrip("/\\")
        warnings.append("scheme_missing_assumed_http")
    if scheme not in SUPPORTED_SCHEMES:
        raise UnsupportedSchemeError(f"unsupported scheme: {scheme}")

    if "\\" in text:
        warnings.append("backslashes_normalised")
        text = text.replace("\\", "/")

    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise URLParseError(f"malformed URL: {exc}") from exc

    netloc = parts.netloc
    has_userinfo = "@" in netloc
    has_password = False
    if has_userinfo:
        userinfo = netloc.rsplit("@", 1)[0]
        has_password = ":" in userinfo
    raw_host = parts.hostname
    if raw_host is None or raw_host == "":
        raise URLParseError("URL has no host")

    try:
        port = parts.port
    except ValueError as exc:
        raise URLParseError("invalid port") from exc
    explicit_port = port is not None
    if port is not None and port == DEFAULT_PORTS[scheme]:
        port = None

    host_type = "domain"
    ip_obfuscated = False
    if "[" in netloc and "]" in netloc:
        try:
            ip6 = ipaddress.IPv6Address(raw_host.split("%")[0])
        except ValueError as exc:
            raise URLParseError("invalid IPv6 host") from exc
        host_ascii = f"[{ip6.compressed}]"
        host_unicode = host_ascii
        host_type = "ipv6"
        if ip6.ipv4_mapped:
            warnings.append("ipv4_mapped_ipv6")
    else:
        decoded = unquote(raw_host)
        if decoded != raw_host:
            warnings.append("percent_encoded_host")
        if set(decoded) & _FORBIDDEN_HOST_CHARS or any(ord(c) < 0x20 for c in decoded):
            raise URLParseError("host contains forbidden characters")
        host_ascii, host_unicode = _to_ascii_host(decoded)
        ipv4 = parse_whatwg_ipv4(host_ascii)
        if ipv4 is not None:
            host_ascii, ip_obfuscated = ipv4
            host_unicode = host_ascii
            host_type = "ipv4"

    path = parts.path or "/"
    query = parts.query
    fragment = parts.fragment
    port_part = f":{port}" if port is not None else ""
    normalized = f"{scheme}://{host_ascii}{port_part}{path}"
    if query:
        normalized += f"?{query}"

    return ParsedURL(
        original=raw,
        scheme=scheme,
        scheme_assumed=scheme_assumed,
        host=host_ascii,
        host_unicode=host_unicode,
        host_type=host_type,
        ip_obfuscated=ip_obfuscated,
        port=port,
        explicit_port=explicit_port,
        path=path,
        query=query,
        fragment=fragment,
        has_userinfo=has_userinfo,
        has_password=has_password,
        normalized=normalized,
        warnings=tuple(warnings),
    )
