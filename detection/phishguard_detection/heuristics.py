"""Transparent rule-based detection.

This is a temporary engine used until a trained model is installed. Its score
is a sum of documented rule weights on a 0-100 scale. It is NOT a probability
and must never be presented as one.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .features import FeatureSet
from .verdicts import LOW_RISK_DISCLAIMER, RiskLevel, Thresholds, classify_score

HEURISTIC_ENGINE_VERSION = "heuristic-1.0.0"


@dataclass(frozen=True)
class Signal:
    feature: str
    value: object
    contribution: float
    explanation: str

    def as_dict(self) -> dict:
        return {
            "feature": self.feature,
            "value": self.value,
            "contribution": self.contribution,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class HeuristicConfig:
    thresholds: Thresholds = field(default_factory=Thresholds)
    multi_signal_bonus: float = 10.0
    multi_signal_min_signals: int = 3


@dataclass(frozen=True)
class HeuristicResult:
    score: float
    risk_level: RiskLevel
    signals: tuple[Signal, ...]
    summary: str
    engine_version: str = HEURISTIC_ENGINE_VERSION


def _signals(fs: FeatureSet) -> list[Signal]:
    v = fs.values
    m = fs.metadata
    out: list[Signal] = []

    def add(feature: str, contribution: float, explanation: str, value: object | None = None) -> None:
        out.append(Signal(feature, v.get(feature) if value is None else value, float(contribution), explanation))

    if v["has_credentials"]:
        add("has_credentials", 35, "The address contains a user name or password before the website name (user@site). "
            "This trick is often used to disguise the real destination.")
    if v["has_ip_host"]:
        if m.get("ip_is_private"):
            add("has_ip_host", 10, "The link points to an internal network address. This is normal for company devices "
                "but unusual in links from outside the company.")
        else:
            add("has_ip_host", 30, "The website uses an IP address instead of a normal domain name.")
        if v["ip_obfuscated"]:
            add("ip_obfuscated", 15, "The IP address is written in an unusual number format, which hides where the link really goes.")
    if v["brand_homoglyph_match"]:
        add("brand_homoglyph_match", 50, f"The website name uses look-alike characters to imitate {m['homoglyph_brand']}.",
            value=m["homoglyph_brand"])
    elif 0 < v["brand_lookalike_distance"] <= 2 or (v["brand_lookalike_distance"] == 0 and m["closest_brand"]):
        add("brand_lookalike_distance", 45,
            f"The website address closely resembles the known brand {m['closest_brand']}, but is not one of its official domains.")
    if v["brand_in_registrable_label"]:
        add("brand_in_registrable_label", 30,
            f"The domain name contains the brand name {m['mentioned_brand']} but is not owned by that brand.")
    if v["brand_in_subdomain"]:
        add("brand_in_subdomain", 30,
            f"A known brand name ({m['mentioned_brand']}) appears in front of an unrelated domain ({m['registrable_domain']}).")
    if v["brand_in_path"] and v["suspicious_keyword_count"] > 0 and not v["brand_in_subdomain"] and not v["brand_in_registrable_label"]:
        add("brand_in_path", 10, f"The link path mentions {m['mentioned_brand']} together with account or login words, on a domain the brand does not own.")
    if v["mixed_script_host"]:
        add("mixed_script_host", 35, "The website name mixes letters from different alphabets, a common way to imitate real domains.")
    elif v["punycode_label_count"] > 0:
        add("punycode_label_count", 10, "The website name uses international characters. This is common and legitimate in many "
            "languages, but can also be used to imitate other domains.")
    if v["subdomain_count"] >= 6:
        add("subdomain_count", 20, "The address contains an unusually complicated domain structure.")
    elif v["subdomain_count"] >= 4:
        add("subdomain_count", 10, "The address has many subdomain levels.")
    if v["hostname_length"] > 50:
        add("hostname_length", 5, "The website name is unusually long.")
    if v["url_length"] > 200:
        add("url_length", 5, "The address is unusually long.")
    if v["hostname_entropy"] > 4.0 and v["hostname_length"] >= 20 and not v["has_ip_host"]:
        add("hostname_entropy", 10, "The website name is long and mixes many different characters, as generated addresses often do.")
    kw = v["suspicious_keyword_count"]
    if kw:
        weight = 5 if kw == 1 else 10 if kw == 2 else 15
        add("suspicious_keyword_count", weight,
            f"The address contains account or login related words ({', '.join(m['matched_keywords'][:4])}). "
            "These words alone do not mean the link is malicious.")
    if v["tld_is_high_abuse"]:
        add("tld_is_high_abuse", 8, f"The domain ending .{m['tld']} is frequently used in phishing campaigns. "
            "Many legitimate sites also use it.")
    if v["has_nonstandard_port"]:
        add("has_nonstandard_port", 10, f"The address uses an unusual network port ({m['port']}).")
    if v["has_double_encoding"]:
        add("has_double_encoding", 10, "The address uses double percent-encoding, which can hide its real content.")
    elif v["percent_encoded_count"] > 15:
        add("percent_encoded_count", 5, "The address contains a lot of encoded characters.")
    if not v["uses_https"] and kw > 0:
        add("uses_https", 5, "The page would be loaded without encryption (http) while the address mentions login or account words.",
            value=False)
    if v["is_url_shortener"]:
        add("is_url_shortener", 10, "This is a link-shortening service, so the final destination is hidden.")
    if v["has_embedded_url"]:
        add("has_embedded_url", 10, "The address contains another web address, which may redirect you somewhere else.")

    if v["is_trusted_brand_domain"]:
        add("is_trusted_brand_domain", -20, f"The domain {m['registrable_domain']} is an official domain of a known brand.")
    return out


def evaluate_heuristics(fs: FeatureSet, config: HeuristicConfig | None = None) -> HeuristicResult:
    config = config or HeuristicConfig()
    signals = _signals(fs)
    positive = [s for s in signals if s.contribution > 0]
    if len(positive) >= config.multi_signal_min_signals:
        signals.append(Signal("multiple_indicators", len(positive), config.multi_signal_bonus,
                              "Several independent warning signs appear together."))
    score = max(0.0, min(100.0, sum(s.contribution for s in signals)))
    level = classify_score(score, config.thresholds)
    if level is RiskLevel.LOW:
        summary = LOW_RISK_DISCLAIMER
    elif level is RiskLevel.SUSPICIOUS:
        summary = "The address shows some warning signs. Check it carefully before entering any information."
    else:
        summary = "The address shows strong signs of phishing."
    signals.sort(key=lambda s: -s.contribution)
    return HeuristicResult(score=round(score, 2), risk_level=level, signals=tuple(signals), summary=summary)
