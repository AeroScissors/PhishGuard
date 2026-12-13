"""Mock provider for automated tests ONLY.

It refuses to construct unless explicitly allowed, and the API refuses to
start with it when PHISHGUARD_ENV is "production".
"""

from __future__ import annotations

from ..features import FeatureSet
from ..verdicts import RiskLevel, Thresholds, classify_score
from .base import DetectionMode, DetectionProvider, ProviderResult, ScoreType


class MockProviderNotAllowed(RuntimeError):
    pass


class MockDetectionProvider(DetectionProvider):
    mode = DetectionMode.TEST_MOCK

    def __init__(self, *, allow: bool = False, fixed_score: float | None = None) -> None:
        if not allow:
            raise MockProviderNotAllowed("MockDetectionProvider is for automated tests only")
        self._fixed = fixed_score

    @property
    def version(self) -> str:
        return "mock-test-only"

    def predict(self, features: FeatureSet, thresholds: Thresholds) -> ProviderResult:
        host = features.metadata.get("hostname", "")
        score = self._fixed
        if score is None:
            score = 95.0 if "mock-high" in host else 45.0 if "mock-suspicious" in host else 5.0
        level = classify_score(score, thresholds)
        return ProviderResult(
            prediction="phishing" if level in (RiskLevel.HIGH, RiskLevel.SUSPICIOUS) else "benign",
            risk_score=score,
            score_type=ScoreType.MOCK_SCORE,
            risk_level=level,
            explanations=[{"feature": "mock", "value": host, "contribution": score,
                           "explanation": "Test-only mock result. Not a real detection."}],
            explanation_method="mock",
            model_version=self.version,
            detection_mode=self.mode,
            summary="Test-only mock result.",
        )
