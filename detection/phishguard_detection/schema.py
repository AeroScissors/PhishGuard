"""Versioned feature schema.

The order of FEATURE_SCHEMA is the order of the numeric feature vector given to
models. Any change to names, order, semantics, the brand list or the keyword
list MUST bump FEATURE_SCHEMA_VERSION (semver: a major bump means models
trained on an older version are incompatible).
"""

from __future__ import annotations

from dataclasses import dataclass

FEATURE_SCHEMA_VERSION = "1.1.0"


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    dtype: str  # "int" | "float" | "bool" (bools are encoded as 0.0/1.0 in the vector)
    description: str


# Schema 1.0.0: the original 35 features. Never reorder or change these.
FEATURE_SCHEMA_1_0: tuple[FeatureSpec, ...] = (
    FeatureSpec("url_length", "int", "Length of the full submitted URL in characters (after control characters are stripped)."),
    FeatureSpec("hostname_length", "int", "Length of the ASCII (punycode) hostname."),
    FeatureSpec("path_length", "int", "Length of the path component."),
    FeatureSpec("query_length", "int", "Length of the query string (without '?')."),
    FeatureSpec("subdomain_count", "int", "Number of labels in front of the registrable domain."),
    FeatureSpec("digit_count", "int", "Number of ASCII digits in the URL."),
    FeatureSpec("special_char_count", "int", "Number of characters that are not letters, digits or one of / : . ? = &."),
    FeatureSpec("hyphen_count", "int", "Number of '-' characters in the hostname."),
    FeatureSpec("url_entropy", "float", "Shannon entropy (bits per character) of the full URL."),
    FeatureSpec("hostname_entropy", "float", "Shannon entropy (bits per character) of the hostname."),
    FeatureSpec("suspicious_keyword_count", "int", "Number of distinct suspicious keywords (login, verify, ...) in host, path and query."),
    FeatureSpec("has_ip_host", "bool", "Hostname is an IPv4 or IPv6 address."),
    FeatureSpec("ip_obfuscated", "bool", "IPv4 host written in decimal/octal/hex or shortened notation."),
    FeatureSpec("is_ipv6_host", "bool", "Hostname is an IPv6 literal."),
    FeatureSpec("punycode_label_count", "int", "Number of hostname labels encoded as punycode (xn--)."),
    FeatureSpec("has_non_ascii_host", "bool", "Unicode form of the hostname contains non-ASCII characters."),
    FeatureSpec("mixed_script_host", "bool", "A single hostname label mixes letters from more than one script (e.g. Latin and Cyrillic)."),
    FeatureSpec("uses_https", "bool", "URL scheme is https."),
    FeatureSpec("tld_is_high_abuse", "bool", "Top-level domain is on a short list of TLDs frequently abused for phishing. Weak signal on its own."),
    FeatureSpec("tld_length", "int", "Length of the public suffix (e.g. 'co.uk' = 5)."),
    FeatureSpec("registrable_domain_length", "int", "Length of the registrable domain (eTLD+1)."),
    FeatureSpec("has_nonstandard_port", "bool", "An explicit port other than 80/443 is used."),
    FeatureSpec("percent_encoded_count", "int", "Number of %XX escape sequences in the URL."),
    FeatureSpec("has_double_encoding", "bool", "URL contains percent-encoded percent signs (%25XX)."),
    FeatureSpec("has_credentials", "bool", "URL contains userinfo (user[:password]@) before the host."),
    FeatureSpec("brand_in_subdomain", "bool", "A known brand name appears as a subdomain label of a domain the brand does not own."),
    FeatureSpec("brand_in_registrable_label", "bool", "A known brand name is embedded in the registrable domain label of a domain the brand does not own."),
    FeatureSpec("brand_in_path", "bool", "A known brand name appears in the path or query of a domain the brand does not own."),
    FeatureSpec("brand_lookalike_distance", "int", "Smallest Damerau-Levenshtein distance between the registrable label and a brand name (10 = no brand within range)."),
    FeatureSpec("brand_homoglyph_match", "bool", "After mapping look-alike characters (0->o, rn->m, Cyrillic a->a ...) the label equals a brand name but the domain is not the brand's."),
    FeatureSpec("is_trusted_brand_domain", "bool", "Registrable domain is one of the official domains in the brand list."),
    FeatureSpec("path_depth", "int", "Number of non-empty path segments."),
    FeatureSpec("query_param_count", "int", "Number of query parameters."),
    FeatureSpec("has_embedded_url", "bool", "Query or path contains another http(s) URL (possible redirect)."),
    FeatureSpec("is_url_shortener", "bool", "Registrable domain is a known URL shortening service."),
)

# Schema 1.1.0 appends these 28 features after the 35 above. A model trained on
# 1.0.0 reads the first 35 values of a 1.1.0 vector, which are unchanged, so
# 1.0.0 models keep working (see is_compatible and feature_names_for).
FEATURE_SCHEMA_1_1_ADDED: tuple[FeatureSpec, ...] = (
    FeatureSpec("host_digit_count", "int", "Number of ASCII digits in the hostname."),
    FeatureSpec("has_www", "bool", "Hostname starts with 'www.'."),
    FeatureSpec("longest_host_label", "int", "Length of the longest dot-separated label of the hostname."),
    FeatureSpec("registrable_label_digit_ratio", "float", "Share of digits in the registrable domain label (e.g. 'shop24' in shop24.com)."),
    FeatureSpec("host_max_consonant_run", "int", "Longest run of consecutive consonant letters in the hostname (random-looking names have long runs)."),
    FeatureSpec("host_vowel_ratio", "float", "Share of vowels among the letters of the hostname."),
    FeatureSpec("subdomain_length", "int", "Length of the part of the hostname in front of the registrable domain."),
    FeatureSpec("host_numeric_label", "bool", "A hostname label in front of the public suffix consists only of digits (not an IP address)."),
    FeatureSpec("keyword_in_host", "int", "Number of distinct suspicious keywords in the hostname."),
    FeatureSpec("keyword_in_path", "int", "Number of distinct suspicious keywords in the decoded path."),
    FeatureSpec("keyword_in_query", "int", "Number of distinct suspicious keywords in the decoded query."),
    FeatureSpec("host_keyword_with_hyphen", "bool", "The hostname contains a hyphen and a suspicious keyword (e.g. secure-login.example)."),
    FeatureSpec("tld_risk_score", "float", "Phishing log-odds of the generic top-level domain from data/tld_risk.json; 0 for country-code, rare and unlisted TLDs."),
    FeatureSpec("on_shared_hosting_platform", "bool", "Hostname is a subdomain of a free or shared hosting platform where anyone can publish (data/hosting_platforms.json)."),
    FeatureSpec("path_script_or_archive_ext", "bool", "The last path segment ends in .php, .asp, .aspx, .jsp, .cgi, .exe or .zip."),
    FeatureSpec("path_html_ext", "bool", "The last path segment ends in .htm or .html."),
    FeatureSpec("path_has_wordpress_dir", "bool", "The path contains a WordPress directory such as /wp-content/ or /wp-admin/ (often seen on compromised sites)."),
    FeatureSpec("path_token_count", "int", "Number of words in the path, split on / - _ . = & ?."),
    FeatureSpec("longest_path_token", "int", "Length of the longest word in the path."),
    FeatureSpec("path_digit_ratio", "float", "Share of digits among the characters of the path."),
    FeatureSpec("path_random_token", "bool", "The path contains a random-looking word: 12+ characters with at least 2 digits and 4 letters."),
    FeatureSpec("path_double_slash", "bool", "The path contains '//'."),
    FeatureSpec("path_ends_slash", "bool", "The path ends with '/'."),
    FeatureSpec("filename_length", "int", "Length of the last path segment."),
    FeatureSpec("path_upper_count", "int", "Number of upper-case letters in the path."),
    FeatureSpec("longest_query_value", "int", "Length of the longest query parameter value."),
    FeatureSpec("query_base64_like", "bool", "The query contains a 24+ character run of base64-style characters (often an encoded e-mail address or token)."),
    FeatureSpec("has_email_address", "bool", "The decoded path or query contains an e-mail address."),
)

FEATURE_SCHEMA: tuple[FeatureSpec, ...] = FEATURE_SCHEMA_1_0 + FEATURE_SCHEMA_1_1_ADDED

FEATURE_NAMES: tuple[str, ...] = tuple(f.name for f in FEATURE_SCHEMA)

# Feature lists of every schema version this server can serve, by major.minor.
# Each minor version only appends features, so each list is a prefix of the next.
_KNOWN_FEATURE_SETS: dict[str, tuple[str, ...]] = {
    "1.0": tuple(f.name for f in FEATURE_SCHEMA_1_0),
    "1.1": FEATURE_NAMES,
}


def known_feature_sets() -> tuple[tuple[str, ...], ...]:
    """Every feature list a model may be trained on, oldest first."""
    return tuple(_KNOWN_FEATURE_SETS.values())


def feature_names_for_count(n_features: int) -> tuple[str, ...] | None:
    """The known feature list with exactly n_features entries (None if none)."""
    for names in _KNOWN_FEATURE_SETS.values():
        if len(names) == n_features:
            return names
    return None


def feature_names_for(schema_version: str) -> tuple[str, ...] | None:
    """The feature names, in order, of a schema version (None if unknown)."""
    parts = str(schema_version).split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    return _KNOWN_FEATURE_SETS.get(f"{int(parts[0])}.{int(parts[1])}")


def schema_as_dict() -> dict:
    return {
        "version": FEATURE_SCHEMA_VERSION,
        "features": [
            {"index": i, "name": f.name, "dtype": f.dtype, "description": f.description,
             "added_in": "1.0.0" if i < len(FEATURE_SCHEMA_1_0) else "1.1.0"}
            for i, f in enumerate(FEATURE_SCHEMA)
        ],
        "compatible_model_schemas": ["1.0.0", "1.1.0"],
    }


def is_compatible(model_schema_version: str, model_feature_names: list[str] | tuple[str, ...]) -> tuple[bool, str]:
    """A model is compatible when it was trained on a schema version this server
    knows (same major version, same or older minor version) AND on exactly that
    version's feature names in order. The server gives such a model the first
    len(model_feature_names) values of its feature vector."""
    try:
        major, minor = (int(x) for x in model_schema_version.split(".")[:2])
        current_major, current_minor = (int(x) for x in FEATURE_SCHEMA_VERSION.split(".")[:2])
    except (ValueError, AttributeError):
        return False, "invalid feature schema version"
    if major != current_major or minor > current_minor:
        return False, f"model uses feature schema {model_schema_version}, server uses {FEATURE_SCHEMA_VERSION}"
    expected = feature_names_for(model_schema_version)
    if expected is None:
        return False, "invalid feature schema version"
    if tuple(model_feature_names) != expected:
        return False, f"model feature names or order differ from feature schema {model_schema_version}"
    if expected == FEATURE_NAMES:
        return True, "compatible"
    return True, f"compatible (feature schema {model_schema_version}: the model reads the first {len(expected)} of {len(FEATURE_NAMES)} features)"
