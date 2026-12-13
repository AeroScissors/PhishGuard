"""Versioned feature schema.

The order of FEATURE_SCHEMA is the order of the numeric feature vector given to
models. Any change to names, order, semantics, the brand list or the keyword
list MUST bump FEATURE_SCHEMA_VERSION (semver: a major bump means models
trained on an older version are incompatible).
"""

from __future__ import annotations

from dataclasses import dataclass

FEATURE_SCHEMA_VERSION = "1.0.0"


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    dtype: str  # "int" | "float" | "bool" (bools are encoded as 0.0/1.0 in the vector)
    description: str


FEATURE_SCHEMA: tuple[FeatureSpec, ...] = (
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

FEATURE_NAMES: tuple[str, ...] = tuple(f.name for f in FEATURE_SCHEMA)


def schema_as_dict() -> dict:
    return {
        "version": FEATURE_SCHEMA_VERSION,
        "features": [
            {"index": i, "name": f.name, "dtype": f.dtype, "description": f.description}
            for i, f in enumerate(FEATURE_SCHEMA)
        ],
    }


def is_compatible(model_schema_version: str, model_feature_names: list[str] | tuple[str, ...]) -> tuple[bool, str]:
    """A model is compatible when it was trained on the same major schema
    version AND the exact same feature names in the same order."""
    try:
        major = int(model_schema_version.split(".")[0])
        current_major = int(FEATURE_SCHEMA_VERSION.split(".")[0])
    except (ValueError, AttributeError):
        return False, "invalid feature schema version"
    if major != current_major:
        return False, f"model uses feature schema {model_schema_version}, server uses {FEATURE_SCHEMA_VERSION}"
    if tuple(model_feature_names) != FEATURE_NAMES:
        return False, "model feature names or order differ from the server feature schema"
    return True, "compatible"
