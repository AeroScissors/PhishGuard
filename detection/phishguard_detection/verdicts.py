"""Risk levels. Risk classification is kept separate from policy actions
(allow / warn / block), which are decided by the API's policy engine."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RiskLevel(str, Enum):
    LOW = "low"
    SUSPICIOUS = "suspicious"
    HIGH = "high"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Thresholds:
    """Score boundaries on a 0-100 scale. `suspicious` <= score < `high` is
    Suspicious, score >= `high` is High risk."""

    suspicious: float = 30.0
    high: float = 60.0

    def __post_init__(self) -> None:
        if not (0 <= self.suspicious < self.high <= 100):
            raise ValueError("thresholds must satisfy 0 <= suspicious < high <= 100")


def classify_score(score: float | None, thresholds: Thresholds) -> RiskLevel:
    if score is None:
        return RiskLevel.UNKNOWN
    if score >= thresholds.high:
        return RiskLevel.HIGH
    if score >= thresholds.suspicious:
        return RiskLevel.SUSPICIOUS
    return RiskLevel.LOW


LOW_RISK_DISCLAIMER = (
    "No strong phishing indicators were found in the address. "
    "This is not a guarantee that the website is safe."
)
