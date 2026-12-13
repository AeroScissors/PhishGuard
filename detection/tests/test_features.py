import math

import pytest

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA, FEATURE_SCHEMA_VERSION, extract_features
from phishguard_detection.features import NO_BRAND_DISTANCE, damerau_levenshtein, is_mixed_script, shannon_entropy, skeleton
from phishguard_detection.schema import is_compatible, schema_as_dict


def f(url):
    return extract_features(url).values


def test_schema_order_and_vector():
    fs = extract_features("https://example.com/")
    assert tuple(fs.values) == FEATURE_NAMES
    assert len(fs.vector) == len(FEATURE_SCHEMA)
    assert all(isinstance(x, float) for x in fs.vector)
    assert fs.schema_version == FEATURE_SCHEMA_VERSION


def test_schema_dict_and_unique_names():
    d = schema_as_dict()
    assert d["version"] == FEATURE_SCHEMA_VERSION
    assert len({x["name"] for x in d["features"]}) == len(FEATURE_NAMES)
    assert all(x["dtype"] in ("int", "float", "bool") for x in d["features"])


def test_determinism():
    url = "https://login.paypa1-secure.example.xyz:8443/a/b?x=1&y=%2541"
    assert extract_features(url).vector == extract_features(url).vector


def test_lengths():
    v = f("https://example.com/abc?def=1")
    assert v["url_length"] == len("https://example.com/abc?def=1")
    assert v["hostname_length"] == len("example.com")
    assert v["path_length"] == 4
    assert v["query_length"] == 5


def test_subdomain_count_uses_public_suffix():
    assert f("https://example.co.uk/")["subdomain_count"] == 0
    assert f("https://a.b.example.co.uk/")["subdomain_count"] == 2
    assert f("https://www.example.com/")["subdomain_count"] == 1


def test_registrable_domain_metadata():
    fs = extract_features("https://a.b.example.co.uk/")
    assert fs.metadata["registrable_domain"] == "example.co.uk"
    assert fs.metadata["public_suffix"] == "co.uk"
    assert fs.metadata["tld"] == "uk"
    assert fs.values["tld_length"] == 5
    assert fs.values["registrable_domain_length"] == len("example.co.uk")


def test_digits_specials_hyphens():
    v = f("https://my-site-1.example.com/a_b~c?x=1")
    assert v["digit_count"] == 2
    assert v["hyphen_count"] == 2
    # '-', '-', '_', '~' are special; '/', ':', '.', '?', '=' are excluded
    assert v["special_char_count"] == 4


def test_entropy():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert math.isclose(shannon_entropy("ab"), 1.0)
    assert f("https://example.com/")["url_entropy"] > 0


def test_keywords():
    fs = extract_features("https://example.com/account/verify?login=1")
    assert fs.values["suspicious_keyword_count"] == 3
    assert fs.metadata["matched_keywords"] == ["account", "login", "verify"]
    assert f("https://example.com/")["suspicious_keyword_count"] == 0


def test_ip_features():
    v = f("http://203.0.113.5/")
    assert v["has_ip_host"] and not v["ip_obfuscated"] and not v["is_ipv6_host"]
    v = f("http://3405803781/")
    assert v["has_ip_host"] and v["ip_obfuscated"]
    v = f("http://[2001:db8::1]/")
    assert v["has_ip_host"] and v["is_ipv6_host"]
    assert extract_features("http://10.0.0.5/").metadata["ip_is_private"]


def test_punycode_and_unicode():
    v = f("https://xn--bcher-kva.de/")
    assert v["punycode_label_count"] == 1
    assert v["has_non_ascii_host"]
    assert not v["mixed_script_host"]
    v = f("https://example.com/")
    assert v["punycode_label_count"] == 0 and not v["has_non_ascii_host"]


def test_mixed_script():
    assert is_mixed_script("pаypal")  # Cyrillic а
    assert not is_mixed_script("paypal")
    assert not is_mixed_script("例え")
    assert not is_mixed_script("пример")
    assert f("https://xn--pypal-4ve.com/")["mixed_script_host"]


def test_https_and_ports():
    assert f("https://example.com/")["uses_https"]
    assert not f("http://example.com/")["uses_https"]
    assert f("https://example.com:8443/")["has_nonstandard_port"]
    assert not f("https://example.com:443/")["has_nonstandard_port"]


def test_tld_high_abuse():
    assert f("https://something.xyz/")["tld_is_high_abuse"]
    assert not f("https://something.com/")["tld_is_high_abuse"]


def test_encoding():
    v = f("https://example.com/%41%42?x=%2541")
    assert v["percent_encoded_count"] == 3
    assert v["has_double_encoding"]
    assert not f("https://example.com/%41")["has_double_encoding"]


def test_credentials():
    assert f("https://user@example.com/")["has_credentials"]
    assert f("https://user:pw@example.com/")["has_credentials"]
    assert not f("https://example.com/user@x")["has_credentials"]


def test_brand_trusted_domain():
    v = f("https://www.paypal.com/signin")
    assert v["is_trusted_brand_domain"]
    assert not v["brand_in_subdomain"]
    assert v["brand_lookalike_distance"] == NO_BRAND_DISTANCE


def test_brand_in_subdomain():
    fs = extract_features("https://paypal.com.account-check.example.net/")
    assert fs.values["brand_in_subdomain"]
    assert fs.metadata["mentioned_brand"] == "paypal"
    assert not fs.values["is_trusted_brand_domain"]


def test_brand_in_registrable_label():
    assert f("https://paypal-secure-login.com/")["brand_in_registrable_label"]
    # short brand names must match whole tokens only
    assert not f("https://groups-example.com/")["brand_in_registrable_label"]
    assert f("https://ups-delivery.com/")["brand_in_registrable_label"]


def test_brand_in_path():
    assert f("https://files.example.net/paypal/login")["brand_in_path"]
    assert not f("https://files.example.net/about")["brand_in_path"]


def test_lookalike_distance():
    fs = extract_features("https://paypai.com/")
    assert fs.values["brand_lookalike_distance"] == 1
    assert fs.metadata["closest_brand"] == "paypal"
    assert f("https://completely-unrelated.com/")["brand_lookalike_distance"] == NO_BRAND_DISTANCE
    # same label as a brand on a domain the brand does not own
    fs = extract_features("https://paypal.example-shop.top/")
    assert fs.values["brand_in_subdomain"]


def test_homoglyph():
    assert skeleton("paypa1") == "paypal"
    assert skeleton("rnicrosoft") == "microsoft"
    assert skeleton("аррӏе") == "apple"
    fs = extract_features("https://rnicrosoft.com/")
    assert fs.values["brand_homoglyph_match"]
    assert fs.metadata["homoglyph_brand"] == "microsoft"
    assert not f("https://microsoft.com/")["brand_homoglyph_match"]


def test_damerau_levenshtein():
    assert damerau_levenshtein("paypal", "paypal") == 0
    assert damerau_levenshtein("paypal", "paypla") == 1  # transposition
    assert damerau_levenshtein("paypal", "paypa") == 1
    assert damerau_levenshtein("", "abc") == 3
    assert damerau_levenshtein("kitten", "sitting") == 3


def test_path_and_query_structure():
    v = f("https://example.com/a/b/c?x=1&y=2&z=")
    assert v["path_depth"] == 3
    assert v["query_param_count"] == 3


def test_embedded_url_and_shortener():
    assert f("https://example.com/redirect?to=https://evil.example/")["has_embedded_url"]
    assert f("https://example.com/r?u=https%3A%2F%2Fevil.example")["has_embedded_url"]
    assert not f("https://example.com/")["has_embedded_url"]
    assert f("https://bit.ly/xyz")["is_url_shortener"]


def test_single_label_host():
    fs = extract_features("http://intranet/")
    assert fs.metadata["registrable_domain"] == "intranet"
    assert fs.values["subdomain_count"] == 0


def test_compatibility_check():
    assert is_compatible(FEATURE_SCHEMA_VERSION, FEATURE_NAMES)[0]
    assert not is_compatible("2.0.0", FEATURE_NAMES)[0]
    assert not is_compatible(FEATURE_SCHEMA_VERSION, list(reversed(FEATURE_NAMES)))[0]
    assert not is_compatible("garbage", FEATURE_NAMES)[0]


@pytest.mark.parametrize("url", ["https://例え.jp/パス", "http://[::1]/", "https://a" + ".b" * 60 + ".com/", "https://x.com/" + "%" * 50])
def test_edge_cases_do_not_crash(url):
    fs = extract_features(url)
    assert len(fs.vector) == len(FEATURE_NAMES)
