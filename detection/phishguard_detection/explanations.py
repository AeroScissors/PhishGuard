"""Plain-English sentences for a model's per-feature contributions.

A trained model says how much each feature moved this link's score (TreeSHAP for
XGBoost, path contributions for the PhishGuard tree format, coefficient x value
for linear models). This module turns one (feature, value, contribution) triple
into a sentence a person can read in the warning page or the console, such as
"The web address uses HTTPS, which lowered the risk estimate."

The sentence states the feature's actual value for this link and the direction
the model moved, nothing more: a contribution is relative to the model's
average link, so the wording says "raised" or "lowered" and never claims that a
single feature makes a link phishing.
"""

from __future__ import annotations

from collections.abc import Callable

from .schema import FEATURE_NAMES

Describer = Callable[[float], str]


def _n(value: float) -> int:
    return int(round(value))


def _plural(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else (many or one + 's')}"


def _pct(value: float) -> str:
    return f"{round(value * 100)}%"


def _flag(yes: str, no: str) -> Describer:
    return lambda v: yes if v >= 0.5 else no


def _count(template: str, one: str, many: str | None = None, *, zero: str | None = None) -> Describer:
    def describe(v: float) -> str:
        c = _n(v)
        if c == 0 and zero is not None:
            return zero
        return template.format(n=_plural(c, one, many))
    return describe


def _length(subject: str, *, zero: str | None = None) -> Describer:
    def describe(v: float) -> str:
        c = _n(v)
        if c == 0 and zero is not None:
            return zero
        return f"{subject} is {_plural(c, 'character')} long"
    return describe


def _tld_risk(v: float) -> str:
    if v == 0:
        return "The ending of the web address (such as .com or a country ending) carries no learned risk"
    if v > 0:
        return "The web address ends in a generic ending (top-level domain) that was common among phishing links in the training data"
    return "The web address ends in a generic ending (top-level domain) that was rare among phishing links in the training data"


def _lookalike(v: float) -> str:
    c = _n(v)
    if c >= 10:
        return "The website name does not resemble any brand on the brand list"
    if c == 0:
        return "The website name matches a brand name on the brand list"
    return f"The website name is {_plural(c, 'letter')} away from a brand name on the brand list"


def _entropy(subject: str) -> Describer:
    def describe(v: float) -> str:
        level = "a very varied mix of characters, as generated names often have" if v >= 4.0 else \
            "a fairly varied mix of characters" if v >= 3.3 else "a fairly regular mix of characters"
        return f"{subject} has {level} ({v:.1f} bits per character)"
    return describe


_DESCRIBE: dict[str, Describer] = {
    # schema 1.0.0
    "url_length": _length("The full web address"),
    "hostname_length": _length("The website name"),
    "path_length": _length("The path after the website name", zero="The address has no path after the website name"),
    "query_length": _length("The query part (after '?')", zero="The address has no query part (after '?')"),
    "subdomain_count": _count("The website name has {n} in front of the main domain", "extra part",
                              zero="The website name has no extra parts in front of the main domain"),
    "digit_count": _count("The web address contains {n}", "digit", zero="The web address contains no digits"),
    "special_char_count": _count("The web address contains {n}", "unusual character",
                                 zero="The web address contains no unusual characters"),
    "hyphen_count": _count("The website name contains {n}", "hyphen", zero="The website name contains no hyphens"),
    "url_entropy": _entropy("The full web address"),
    "hostname_entropy": _entropy("The website name"),
    "suspicious_keyword_count": _count("The web address contains {n} often used in phishing (such as login or verify)",
                                       "word", zero="The web address contains no words often used in phishing"),
    "has_ip_host": _flag("The link goes to a numeric IP address instead of a website name",
                         "The link uses a website name, not a numeric IP address"),
    "ip_obfuscated": _flag("The IP address is written in a disguised form", "The address is not a disguised IP address"),
    "is_ipv6_host": _flag("The link goes to an IPv6 address", "The link does not go to an IPv6 address"),
    "punycode_label_count": _count("The website name has {n} written in encoded international form (xn--)", "part",
                                   zero="The website name has no encoded international parts (xn--)"),
    "has_non_ascii_host": _flag("The website name contains non-English letters",
                                "The website name uses only plain English letters"),
    "mixed_script_host": _flag("The website name mixes letters from different alphabets (a look-alike trick)",
                               "The website name does not mix alphabets"),
    "uses_https": _flag("The web address uses HTTPS", "The web address does not use HTTPS"),
    "tld_is_high_abuse": _flag("The web address ends in an ending often abused for phishing",
                               "The web address does not end in an ending often abused for phishing"),
    "tld_length": _length("The ending of the web address (such as .com)"),
    "registrable_domain_length": _length("The main domain"),
    "has_nonstandard_port": _flag("The link uses an unusual port number", "The link uses the standard port"),
    "percent_encoded_count": _count("The web address contains {n}", "encoded character",
                                    zero="The web address contains no encoded characters"),
    "has_double_encoding": _flag("The web address is encoded twice (this can hide its real content)",
                                 "The web address is not encoded twice"),
    "has_credentials": _flag("The web address has a user name before the website name (user@site), a disguise trick",
                             "The web address has no user name before the website name"),
    "brand_in_subdomain": _flag("A brand name appears in front of a domain that the brand does not own",
                                "No brand name appears in front of the main domain"),
    "brand_in_registrable_label": _flag("A brand name is built into a domain that the brand does not own",
                                        "The main domain does not contain a brand name it does not own"),
    "brand_in_path": _flag("A brand name appears in the path of a site that the brand does not own",
                           "No brand name appears in the path"),
    "brand_lookalike_distance": _lookalike,
    "brand_homoglyph_match": _flag("The website name imitates a brand with look-alike characters",
                                   "The website name does not imitate a brand with look-alike characters"),
    "is_trusted_brand_domain": _flag("The link goes to an official domain of a known brand",
                                     "The link does not go to an official domain of a known brand"),
    "path_depth": _count("The path has {n}", "folder level", zero="The path has no folders"),
    "query_param_count": _count("The address has {n}", "query parameter", zero="The address has no query parameters"),
    "has_embedded_url": _flag("The web address contains another web address (a possible redirect)",
                              "The web address does not contain another web address"),
    "is_url_shortener": _flag("The link uses a URL shortening service (this hides the destination)",
                              "The link does not use a URL shortening service"),
    # schema 1.1.0
    "host_digit_count": _count("The website name contains {n}", "digit", zero="The website name contains no digits"),
    "has_www": _flag("The website name starts with www.", "The website name does not start with www."),
    "longest_host_label": _length("The longest part of the website name"),
    "registrable_label_digit_ratio": lambda v: (f"{_pct(v)} of the main domain name is digits" if v > 0
                                                else "The main domain name contains no digits"),
    "host_max_consonant_run": lambda v: (f"The website name has {_n(v)} consonants in a row (this can mean a made-up name)"
                                         if _n(v) >= 4 else
                                         f"The website name has at most {_plural(_n(v), 'consonant')} in a row"),
    "host_vowel_ratio": lambda v: f"{_pct(v)} of the letters in the website name are vowels",
    "subdomain_length": _length("The part in front of the main domain",
                                zero="There is nothing in front of the main domain"),
    "host_numeric_label": _flag("Part of the website name is only numbers",
                                "No part of the website name is only numbers"),
    "keyword_in_host": _count("The website name contains {n} often used in phishing", "word",
                              zero="The website name contains no words often used in phishing"),
    "keyword_in_path": _count("The path contains {n} often used in phishing", "word",
                              zero="The path contains no words often used in phishing"),
    "keyword_in_query": _count("The query part contains {n} often used in phishing", "word",
                               zero="The query part contains no words often used in phishing"),
    "host_keyword_with_hyphen": _flag("The website name joins a phishing word with a hyphen (like secure-login)",
                                      "The website name does not join a phishing word with a hyphen"),
    "tld_risk_score": _tld_risk,
    "on_shared_hosting_platform": _flag("The site is on a free or shared hosting service where anyone can publish",
                                        "The site is not on a free or shared hosting service"),
    "path_script_or_archive_ext": _flag("The path ends in a script or download file (such as .php or .zip)",
                                        "The path does not end in a script or download file"),
    "path_html_ext": _flag("The path ends in an .html page", "The path does not end in an .html page"),
    "path_has_wordpress_dir": _flag("The path contains a WordPress folder (often seen on hacked sites)",
                                    "The path contains no WordPress folder"),
    "path_token_count": _count("The path has {n}", "word", zero="The path has no words"),
    "longest_path_token": _length("The longest word in the path", zero="The path has no words"),
    "path_digit_ratio": lambda v: (f"{_pct(v)} of the path is digits" if v > 0 else "The path contains no digits"),
    "path_random_token": _flag("The path contains a random-looking code", "The path contains no random-looking code"),
    "path_double_slash": _flag("The path contains a double slash (//)", "The path contains no double slash"),
    "path_ends_slash": _flag("The path ends with a slash", "The path does not end with a slash"),
    "filename_length": _length("The last part of the path", zero="The path has no file or page name"),
    "path_upper_count": _count("The path contains {n}", "capital letter", zero="The path contains no capital letters"),
    "longest_query_value": _length("The longest value in the query part", zero="The query part has no values"),
    "query_base64_like": _flag("The query part contains a long encoded code (often a hidden e-mail address or token)",
                               "The query part contains no long encoded code"),
    "has_email_address": _flag("The web address contains an e-mail address", "The web address contains no e-mail address"),
}

if set(_DESCRIBE) != set(FEATURE_NAMES):  # every feature of the current schema needs a sentence
    raise RuntimeError(f"explanation sentences missing for {sorted(set(FEATURE_NAMES) - set(_DESCRIBE))}")


# Inputs of a stacked model that are not schema features (see providers/char_model.py). A score
# has no plain-English level, so the sentence follows which way it moved the estimate.
_DESCRIBE_EXTRA: dict[str, tuple[str, str]] = {
    "char_model_score": ("The letters and words in this address look like phishing addresses the model learned from",
                         "The letters and words in this address look like ordinary addresses"),
}


def explain(feature: str, value: float, contribution: float) -> str:
    """One sentence: what this link's value is, and which way it moved the score."""
    describe = _DESCRIBE.get(feature)
    if feature in _DESCRIBE_EXTRA:
        fact = _DESCRIBE_EXTRA[feature][contribution <= 0]
    else:
        fact = describe(float(value)) if describe else f"{feature} is {value:g}"
    effect = "raised" if contribution > 0 else "lowered"
    return f"{fact}, which {effect} the risk estimate."


def sentence_coverage() -> set[str]:
    return set(_DESCRIBE)
