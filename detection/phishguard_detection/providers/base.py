from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum

from ..features import FeatureSet
from ..verdicts import RiskLevel, Thresholds


class DetectionMode(str, Enum):
    HEURISTIC = "heuristic"
    TRAINED_MODEL = "trained_model"
    TEST_MOCK = "test_mock"


class ScoreType(str, Enum):
    HEURISTIC_SCORE = "heuristic_score"  # sum of rule weights, 0-100, NOT a probability
    MODEL_PROBABILITY = "model_probability"  # calibrated or uncalibrated classifier probability x 100
    MOCK_SCORE = "mock_score"  # fixed test value


@dataclass
class ProviderResult:
    prediction: str  # "phishing" | "benign" | "unknown"
    risk_score: float | None  # 0-100
    score_type: ScoreType
    risk_level: RiskLevel
    explanations: list[dict] = field(default_factory=list)
    explanation_method: str = "rules"
    model_version: str = ""
    detection_mode: DetectionMode = DetectionMode.HEURISTIC
    latency_ms: float = 0.0
    summary: str = ""

    def as_dict(self) -> dict:
        return {
            "prediction": self.prediction,
            "risk_score": self.risk_score,
            "score_type": self.score_type.value,
            "risk_level": self.risk_level.value,
            "explanations": self.explanations,
            "explanation_method": self.explanation_method,
            "model_version": self.model_version,
            "detection_mode": self.detection_mode.value,
            "latency_ms": round(self.latency_ms, 3),
            "summary": self.summary,
        }


class DetectionProvider(ABC):
    mode: DetectionMode

    @property
    @abstractmethod
    def version(self) -> str: ...

    @abstractmethod
    def predict(self, features: FeatureSet, thresholds: Thresholds) -> ProviderResult: ...
