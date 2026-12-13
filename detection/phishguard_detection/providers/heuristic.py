from __future__ import annotations

import time

from ..features import FeatureSet
from ..heuristics import HEURISTIC_ENGINE_VERSION, HeuristicConfig, evaluate_heuristics
from ..verdicts import RiskLevel, Thresholds
from .base import DetectionMode, DetectionProvider, ProviderResult, ScoreType


class HeuristicDetectionProvider(DetectionProvider):
    mode = DetectionMode.HEURISTIC

    def __init__(self, config: HeuristicConfig | None = None) -> None:
        self._config = config or HeuristicConfig()

    @property
    def version(self) -> str:
        return HEURISTIC_ENGINE_VERSION

    def predict(self, features: FeatureSet, thresholds: Thresholds) -> ProviderResult:
        start = time.perf_counter()
        cfg = HeuristicConfig(
            thresholds=thresholds,
            multi_signal_bonus=self._config.multi_signal_bonus,
            multi_signal_min_signals=self._config.multi_signal_min_signals,
        )
        result = evaluate_heuristics(features, cfg)
        prediction = "phishing" if result.risk_level in (RiskLevel.HIGH, RiskLevel.SUSPICIOUS) else "benign"
        return ProviderResult(
            prediction=prediction,
            risk_score=result.score,
            score_type=ScoreType.HEURISTIC_SCORE,
            risk_level=result.risk_level,
            explanations=[s.as_dict() for s in result.signals],
            explanation_method="rules",
            model_version=self.version,
            detection_mode=self.mode,
            latency_ms=(time.perf_counter() - start) * 1000,
            summary=result.summary,
        )
