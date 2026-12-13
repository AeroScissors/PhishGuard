"""PhishGuard detection core.

This package is shared by the API (production inference) and the model
pipeline (dataset export / future training) so that both use exactly the same
feature extraction code. Nothing in this package performs network access:
URLs are analysed as strings only and are never visited.
"""

from .schema import FEATURE_SCHEMA, FEATURE_SCHEMA_VERSION, FEATURE_NAMES
from .features import FeatureSet, extract_features
from .url_parsing import ParsedURL, URLParseError, UnsupportedSchemeError, parse_url
from .heuristics import HeuristicConfig, HeuristicResult, Signal, evaluate_heuristics
from .verdicts import RiskLevel, Thresholds, classify_score

__all__ = [
    "FEATURE_SCHEMA",
    "FEATURE_SCHEMA_VERSION",
    "FEATURE_NAMES",
    "FeatureSet",
    "extract_features",
    "ParsedURL",
    "URLParseError",
    "UnsupportedSchemeError",
    "parse_url",
    "HeuristicConfig",
    "HeuristicResult",
    "Signal",
    "evaluate_heuristics",
    "RiskLevel",
    "Thresholds",
    "classify_score",
]

__version__ = "1.0.0"
