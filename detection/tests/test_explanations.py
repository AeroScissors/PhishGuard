from phishguard_detection import FEATURE_NAMES, extract_features
from phishguard_detection.explanations import explain, sentence_coverage


def test_every_feature_has_a_plain_sentence():
    assert sentence_coverage() == set(FEATURE_NAMES)
    vec = extract_features("https://secure-login.paypal.com.example-verify.top/wp-admin/signin.php?user=a@b.test").vector
    for name, value in zip(FEATURE_NAMES, vec, strict=True):
        for c in (0.3, -0.3):
            text = explain(name, value, c)
            assert name not in text  # no internal feature names in user-facing text
            assert text.endswith(("raised the risk estimate.", "lowered the risk estimate."))
            assert ("raised" in text) == (c > 0)


def test_sentences_state_this_links_value():
    assert explain("uses_https", 1, -0.2) == "The web address uses HTTPS, which lowered the risk estimate."
    assert explain("uses_https", 0, 0.4) == "The web address does not use HTTPS, which raised the risk estimate."
    assert explain("hyphen_count", 2, 0.1) == "The website name contains 2 hyphens, which raised the risk estimate."
    assert explain("hyphen_count", 1, 0.1) == "The website name contains 1 hyphen, which raised the risk estimate."
    assert explain("hostname_length", 41, 0.5) == "The website name is 41 characters long, which raised the risk estimate."
    assert explain("brand_lookalike_distance", 10, -0.1).startswith("The website name does not resemble any brand")
    assert explain("path_digit_ratio", 0.25, 0.1).startswith("25% of the path is digits")


def test_unknown_feature_falls_back_without_error():
    assert explain("not_a_feature", 3, 1) == "not_a_feature is 3, which raised the risk estimate."
