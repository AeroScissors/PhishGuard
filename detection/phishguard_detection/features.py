"""Deterministic URL feature extraction.

`extract_features` is the single entry point used by the API and by the
model pipeline. It never performs network access.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from urllib.parse import parse_qsl, unquote

import idna
import tldextract

from .schema import FEATURE_NAMES, FEATURE_SCHEMA, FEATURE_SCHEMA_VERSION
from .url_parsing import ParsedURL, parse_url

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login", "log-in", "signin", "sign-in", "logon", "verify", "verification",
    "account", "update", "secure", "security", "banking", "confirm", "password",
    "passwd", "credential", "wallet", "suspend", "suspended", "unlock", "billing",
    "invoice", "payment", "webscr", "authenticate", "auth", "recover", "recovery",
    "validate", "reactivate", "limited", "unusual", "alert", "support", "helpdesk",
    "kyc", "refund", "otp",
)

HIGH_ABUSE_TLDS: frozenset[str] = frozenset({
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga",
    "work", "rest", "cam", "icu", "buzz", "monster", "sbs", "cfd", "lol", "quest",
})

URL_SHORTENERS: frozenset[str] = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id",
    "bl.ink", "short.io", "lnkd.in",
})

NO_BRAND_DISTANCE = 10
_SPECIAL_EXCLUDED = set("/:.?=&")
_PERCENT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_DOUBLE_ENC_RE = re.compile(r"%25[0-9a-fA-F]{2}")
_EMBEDDED_URL_RE = re.compile(r"(https?(:|%3a)(//|%2f%2f))", re.IGNORECASE)
_TOKEN_RE = re.compile(r"[a-z0-9]+")

_CONFUSABLE_SCRIPTS = {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"}

# Look-alike mapping used to build a "skeleton" of a label. Deliberately small
# and explicit so that its behaviour is predictable and testable.
_HOMOGLYPHS = {
    "0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "8": "b", "9": "g", "$": "s", "@": "a",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ɡ": "g",
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t", "ε": "e",
    "ı": "i", "ł": "l", "ß": "b",
}
_MULTI_HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u"))

_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
))

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)


@lru_cache(maxsize=1)
def load_brands() -> dict[str, tuple[str, ...]]:
    raw = json.loads(resources.files("phishguard_detection").joinpath("data/brands.json").read_text("utf-8"))
    return {k: tuple(v) for k, v in raw["brands"].items()}


@lru_cache(maxsize=1)
def trusted_domains() -> frozenset[str]:
    return frozenset(d for domains in load_brands().values() for d in domains)


@lru_cache(maxsize=1)
def _brand_label_exceptions() -> dict[str, str]:
    raw = json.loads(resources.files("phishguard_detection").joinpath("data/brand_label_exceptions.json").read_text("utf-8"))
    return {host: entry["brand"] for host, entry in raw.items()}


@lru_cache(maxsize=1)
def tld_risk_table() -> dict[str, float]:
    raw = json.loads(resources.files("phishguard_detection").joinpath("data/tld_risk.json").read_text("utf-8"))
    return {str(k): float(v) for k, v in raw["tlds"].items()}


@lru_cache(maxsize=1)
def hosting_platforms() -> tuple[str, ...]:
    raw = json.loads(resources.files("phishguard_detection").joinpath("data/hosting_platforms.json").read_text("utf-8"))
    return tuple(str(p).lower() for p in raw["platforms"])


_VOWELS = frozenset("aeiou")
_PATH_SPLIT_RE = re.compile(r"[/\-_.=&?]+")
_SCRIPT_EXT_RE = re.compile(r"\.(php|asp|aspx|jsp|cgi|exe|zip)$", re.IGNORECASE)
_HTML_EXT_RE = re.compile(r"\.html?$", re.IGNORECASE)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


def _random_token(token: str) -> bool:
    return len(token) >= 12 and sum(c.isdigit() for c in token) >= 2 and sum(c.isalpha() for c in token) >= 4


def _features_1_1(parsed: ParsedURL, subdomain: str, reg_label: str, tld: str) -> dict[str, float | int | bool]:
    """The 28 features added in schema 1.1.0 (see schema.FEATURE_SCHEMA_1_1_ADDED)."""
    host = parsed.host
    is_domain = parsed.host_type == "domain"
    labels = host.split(".") if is_domain else [host]
    letters = [c for c in host if "a" <= c <= "z"]
    run = longest_run = 0
    for c in host:
        if "a" <= c <= "z" and c not in _VOWELS:
            run += 1
            longest_run = max(longest_run, run)
        else:
            run = 0
    path = parsed.path or "/"
    path_decoded = unquote(path).lower()
    query_decoded = unquote(parsed.query).lower()
    tokens = [t for t in _PATH_SPLIT_RE.split(path) if t]
    last_segment = path.rsplit("/", 1)[-1]
    query_values = [len(v) for _, v in parse_qsl(parsed.query, keep_blank_values=True)] if parsed.query else []
    kw_host = sum(1 for k in SUSPICIOUS_KEYWORDS if k in host)
    front_labels = [lbl for lbl in (subdomain.split(".") if subdomain else []) + [reg_label] if lbl]
    return {
        "host_digit_count": sum(c.isdigit() for c in host),
        "has_www": host.startswith("www."),
        "longest_host_label": max((len(lbl) for lbl in labels), default=0),
        "registrable_label_digit_ratio": round(sum(c.isdigit() for c in reg_label) / len(reg_label), 6) if is_domain and reg_label else 0.0,
        "host_max_consonant_run": longest_run,
        "host_vowel_ratio": round(sum(c in _VOWELS for c in letters) / len(letters), 6) if letters else 0.0,
        "subdomain_length": len(subdomain),
        "host_numeric_label": is_domain and any(lbl.isdigit() for lbl in front_labels),
        "keyword_in_host": kw_host,
        "keyword_in_path": sum(1 for k in SUSPICIOUS_KEYWORDS if k in path_decoded),
        "keyword_in_query": sum(1 for k in SUSPICIOUS_KEYWORDS if k in query_decoded),
        "host_keyword_with_hyphen": "-" in host and kw_host > 0,
        "tld_risk_score": tld_risk_table().get(tld, 0.0) if is_domain else 0.0,
        "on_shared_hosting_platform": is_domain and any(host.endswith("." + p) for p in hosting_platforms()),
        "path_script_or_archive_ext": bool(_SCRIPT_EXT_RE.search(last_segment)),
        "path_html_ext": bool(_HTML_EXT_RE.search(last_segment)),
        "path_has_wordpress_dir": "/wp-" in path.lower(),
        "path_token_count": len(tokens),
        "longest_path_token": max((len(t) for t in tokens), default=0),
        "path_digit_ratio": round(sum(c.isdigit() for c in path) / len(path), 6),
        "path_random_token": any(_random_token(t) for t in tokens),
        "path_double_slash": "//" in path,
        "path_ends_slash": path.endswith("/"),
        "filename_length": len(last_segment),
        "path_upper_count": sum(c.isupper() for c in path),
        "longest_query_value": max(query_values, default=0),
        "query_base64_like": bool(_BASE64_RE.search(parsed.query)),
        "has_email_address": bool(_EMAIL_RE.search(unquote(parsed.path)) or _EMAIL_RE.search(unquote(parsed.query))),
    }


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (adjacent transpositions count 1)."""
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    prev2: list[int] | None = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[lb]


def skeleton(label: str) -> str:
    s = unicodedata.normalize("NFKC", label.lower())
    s = "".join(_HOMOGLYPHS.get(ch, ch) for ch in s)
    for seq, rep in _MULTI_HOMOGLYPHS:
        s = s.replace(seq, rep)
    s = "".join(ch for ch in unicodedata.normalize("NFKD", s) if not unicodedata.combining(ch))
    return s.replace("-", "")


def _scripts(label: str) -> set[str]:
    scripts = set()
    for ch in label:
        if not ch.isalpha():
            continue
        try:
            name = unicodedata.name(ch)
        except ValueError:
            continue
        scripts.add(name.split(" ")[0])
    return scripts


def is_mixed_script(label: str) -> bool:
    scripts = _scripts(label)
    if len(scripts) < 2:
        return False
    confusable = scripts & _CONFUSABLE_SCRIPTS
    return bool(confusable) and (("LATIN" in scripts) or len(confusable) > 1)


def _tokens(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.lower()))


def _brand_mentioned(text_tokens: set[str], text: str, brand: str) -> bool:
    if brand in text_tokens:
        return True
    # Substring matching only for longer brand names to avoid false hits such
    # as "ups" inside "groups".
    return len(brand) >= 5 and brand in text


@dataclass(frozen=True)
class FeatureSet:
    schema_version: str
    values: dict[str, float | int | bool]
    metadata: dict
    parsed: ParsedURL | None = None
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def vector(self) -> list[float]:
        return [float(self.values[name]) for name in FEATURE_NAMES]


def _ip_is_private(parsed: ParsedURL) -> bool:
    if parsed.host_type not in ("ipv4", "ipv6"):
        return False
    try:
        ip = ipaddress.ip_address(parsed.host.strip("[]"))
    except ValueError:
        return False
    return any(ip in net for net in _INTERNAL_NETWORKS if ip.version == net.version)


def _registrable(parsed: ParsedURL) -> tuple[str, str, str, str]:
    """Return (subdomain, registrable_label, suffix, registrable_domain)."""
    if parsed.host_type != "domain":
        return "", parsed.host, "", parsed.host
    ext = _EXTRACTOR(parsed.host)
    if not ext.suffix:
        # Single-label or unknown suffix (e.g. "localhost", "intranet").
        labels = parsed.host.split(".")
        return ".".join(labels[:-1]), labels[-1], "", parsed.host
    registrable = f"{ext.domain}.{ext.suffix}" if ext.domain else ext.suffix
    return ext.subdomain, ext.domain, ext.suffix, registrable


def extract_from_parsed(parsed: ParsedURL) -> FeatureSet:
    brands = load_brands()
    url_text = re.sub(r"[\t\n\r]", "", parsed.original).strip()
    host = parsed.host
    subdomain, reg_label, suffix, registrable = _registrable(parsed)

    try:
        reg_label_unicode = idna.decode(reg_label) if reg_label.startswith("xn--") else reg_label
    except idna.IDNAError:
        reg_label_unicode = reg_label

    lowered_all = f"{host} {unquote(parsed.path)} {unquote(parsed.query)}".lower()
    matched_keywords = sorted({k for k in SUSPICIOUS_KEYWORDS if k in lowered_all})

    unicode_labels = parsed.host_unicode.split(".")
    ascii_labels = host.split(".") if parsed.host_type == "domain" else []

    is_trusted = registrable in trusted_domains()

    sub_tokens = _tokens(subdomain)
    sub_tokens |= {skeleton(t) for t in sub_tokens}
    reg_tokens = _tokens(reg_label)
    path_text = unquote(f"{parsed.path} {parsed.query}").lower()
    path_tokens = _tokens(path_text)
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True) if parsed.query else []
    gmail_path_text = path_text
    if host == "login.nvgs.nvidia.com" and parsed.scheme == "https" and parsed.path in {"/v1/login", "/v1/login/identifier"}:
        # NVIDIA's sign-in form can carry the user's email address in the URL.
        # An address in that field does not imply the page is a Gmail login.
        other_pairs = [(key, value) for key, value in query_pairs
                       if key.lower() != "email" or not re.fullmatch(r"[a-z0-9._+\-]+@gmail\.com", value, re.IGNORECASE)]
        if len(other_pairs) != len(query_pairs):
            gmail_path_text = f"{unquote(parsed.path)} " + "&".join(f"{key}={value}" for key, value in other_pairs)
            gmail_path_text = gmail_path_text.lower()

    brand_in_sub = brand_in_reg = brand_in_path = False
    mentioned_brand: str | None = None
    best_distance = NO_BRAND_DISTANCE
    closest_brand: str | None = None
    homoglyph_brand: str | None = None

    if parsed.host_type == "domain" and not is_trusted:
        label_skeleton = skeleton(reg_label_unicode)
        label_exception = _brand_label_exceptions().get(host)
        for brand, official in brands.items():
            if registrable in official:
                continue
            if _brand_mentioned(sub_tokens, subdomain, brand):
                brand_in_sub = True
                mentioned_brand = mentioned_brand or brand
            if label_skeleton == brand and reg_label_unicode != brand:
                homoglyph_brand = homoglyph_brand or brand
            if brand == label_exception:
                continue
            if reg_label != brand and _brand_mentioned(reg_tokens, reg_label, brand):
                brand_in_reg = True
                mentioned_brand = mentioned_brand or brand
            if len(brand) >= 4:
                d = damerau_levenshtein(reg_label, brand)
                if d < best_distance:
                    best_distance, closest_brand = d, brand
        if best_distance == 0 and reg_label in brands:
            # The label equals a brand name but on a domain the brand does not
            # officially use (e.g. paypal.example-tld). Treat as impersonation.
            closest_brand = reg_label
    if not is_trusted:
        for brand, official in brands.items():
            brand_text = gmail_path_text if brand == "gmail" else path_text
            tokens = path_tokens if brand_text == path_text else _tokens(brand_text)
            if registrable not in official and _brand_mentioned(tokens, brand_text, brand):
                brand_in_path = True
                mentioned_brand = mentioned_brand or brand
                break
    min_len = len(closest_brand) if closest_brand else 0
    if closest_brand and best_distance > max(1, min_len // 3):
        # Too far away to be meaningful.
        best_distance, closest_brand = NO_BRAND_DISTANCE, None

    tld = suffix.split(".")[-1] if suffix else ""

    values: dict[str, float | int | bool] = {
        "url_length": len(url_text),
        "hostname_length": len(host),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "subdomain_count": len([s for s in subdomain.split(".") if s]) if subdomain else 0,
        "digit_count": sum(ch.isdigit() for ch in url_text),
        "special_char_count": sum(1 for ch in url_text if not ch.isalnum() and ch not in _SPECIAL_EXCLUDED),
        "hyphen_count": host.count("-"),
        "url_entropy": round(shannon_entropy(url_text), 6),
        "hostname_entropy": round(shannon_entropy(host), 6),
        "suspicious_keyword_count": len(matched_keywords),
        "has_ip_host": parsed.host_type in ("ipv4", "ipv6"),
        "ip_obfuscated": parsed.ip_obfuscated,
        "is_ipv6_host": parsed.host_type == "ipv6",
        "punycode_label_count": sum(1 for lbl in ascii_labels if lbl.startswith("xn--")),
        "has_non_ascii_host": not parsed.host_unicode.isascii(),
        "mixed_script_host": any(is_mixed_script(lbl) for lbl in unicode_labels),
        "uses_https": parsed.scheme == "https",
        "tld_is_high_abuse": tld in HIGH_ABUSE_TLDS,
        "tld_length": len(suffix),
        "registrable_domain_length": len(registrable),
        "has_nonstandard_port": parsed.port is not None,
        "percent_encoded_count": len(_PERCENT_RE.findall(url_text)),
        "has_double_encoding": bool(_DOUBLE_ENC_RE.search(url_text)),
        "has_credentials": parsed.has_userinfo,
        "brand_in_subdomain": brand_in_sub,
        "brand_in_registrable_label": brand_in_reg,
        "brand_in_path": brand_in_path,
        "brand_lookalike_distance": best_distance,
        "brand_homoglyph_match": homoglyph_brand is not None,
        "is_trusted_brand_domain": is_trusted,
        "path_depth": len([p for p in parsed.path.split("/") if p]),
        "query_param_count": len(query_pairs),
        "has_embedded_url": bool(_EMBEDDED_URL_RE.search(f"{parsed.path}?{parsed.query}")),
        "is_url_shortener": registrable in URL_SHORTENERS,
    }
    values.update(_features_1_1(parsed, subdomain, reg_label, tld))
    assert tuple(values) == FEATURE_NAMES, "feature order drifted from schema"

    metadata = {
        "scheme": parsed.scheme,
        "hostname": host,
        "hostname_unicode": parsed.host_unicode,
        "host_type": parsed.host_type,
        "tld": tld,
        "public_suffix": suffix,
        "registrable_domain": registrable,
        "subdomain": subdomain,
        "port": parsed.port,
        "matched_keywords": matched_keywords,
        "closest_brand": closest_brand,
        "mentioned_brand": mentioned_brand,
        "homoglyph_brand": homoglyph_brand,
        "ip_is_private": _ip_is_private(parsed),
    }
    return FeatureSet(
        schema_version=FEATURE_SCHEMA_VERSION,
        values=values,
        metadata=metadata,
        parsed=parsed,
        warnings=parsed.warnings,
    )


def extract_features(url: str) -> FeatureSet:
    """Parse and extract features. Raises URLParseError for unusable input."""
    return extract_from_parsed(parse_url(url))


def feature_dtypes() -> dict[str, str]:
    return {f.name: f.dtype for f in FEATURE_SCHEMA}
