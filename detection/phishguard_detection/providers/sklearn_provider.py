"""Trained model provider.

Loads a registered, integrity-checked model artifact (skops, PhishGuard tree
JSON, XGBoost JSON or XGBoost plus character model; see ``artifacts.py``) and returns predictions with
per-feature explanations for the link being checked. The explanation method
depends on the format (see ``model_engines.py``). The class keeps its original
name because the server, the kit and the tests import it by that name.
"""

from __future__ import annotations

import time
from pathlib import Path

from ..explanations import explain
from ..features import FeatureSet
from ..verdicts import RiskLevel, Thresholds, classify_score
from .artifacts import ModelManifest, load_model, read_manifest, verify_samples
from .base import DetectionMode, DetectionProvider, ProviderResult, ScoreType
from .model_engines import SkopsEngine

TOP_EXPLANATIONS = 6


class SklearnDetectionProvider(DetectionProvider):
    mode = DetectionMode.TRAINED_MODEL

    def __init__(self, model, manifest: ModelManifest) -> None:
        # A bare scikit-learn estimator is wrapped like a skops-loaded one.
        self._engine = model if hasattr(model, "explanation_method") else SkopsEngine(model)
        self._manifest = manifest
        self._explainer_kind = self._engine.explanation_method

    @classmethod
    def from_directory(cls, directory: Path) -> "SklearnDetectionProvider":
        manifest = read_manifest(directory)
        engine = load_model(directory, manifest)
        # Checked on every load, not only at registration and activation, so a
        # model whose behaviour changed (edited file with a rewritten hash, a
        # different library version) is never served.
        if manifest.verification_samples:
            verify_samples(engine, manifest)
        return cls(engine, manifest)

    @property
    def version(self) -> str:
        return f"{self._manifest.model_id}@{self._manifest.model_version}"

    @property
    def manifest(self) -> ModelManifest:
        return self._manifest

    @property
    def explanation_units(self) -> str:
        return self._engine.explanation_units

    def vector_for(self, features: FeatureSet) -> list[float]:
        """The inputs this model scores for a link: ``features.vector``, plus the character model's score when stacked."""
        make = getattr(self._engine, "vector_for", None)
        return make(features) if make else features.vector

    def probability(self, vector: list[float]) -> float:
        return self._engine.predict_proba(vector)

    def _explain(self, vector: list[float]) -> list[dict]:
        contributions = sorted(self._engine.contributions(vector), key=lambda t: -abs(t[1]))
        out = []
        for name, contrib, value in contributions[:TOP_EXPLANATIONS]:
            if contrib == 0:
                continue
            if self._explainer_kind == "global_importance":
                text = f"{name} is one of the features this model relies on most (global importance, not specific to this link)."
            else:
                text = explain(name, value, contrib)
            out.append({"feature": name, "value": value, "contribution": round(contrib, 6), "explanation": text})
        return out

    def predict(self, features: FeatureSet, thresholds: Thresholds) -> ProviderResult:
        start = time.perf_counter()
        vector = self.vector_for(features)
        proba = float(self._engine.predict_proba(vector))
        score = round(proba * 100, 2)
        level = classify_score(score, thresholds)
        try:
            explanations = self._explain(vector)
        except Exception:  # noqa: BLE001 - explanations must never break detection
            explanations = []
        latency = (time.perf_counter() - start) * 1000
        if level is RiskLevel.LOW:
            summary = "The trained model found no strong phishing indicators. This is not a guarantee that the website is safe."
        else:
            summary = f"Trained model risk score: {score:.1f} / 100. This is a model score, not a certainty."
        return ProviderResult(
            prediction="phishing" if proba >= self._manifest.decision_threshold else "benign",
            risk_score=score,
            score_type=ScoreType.MODEL_PROBABILITY,
            risk_level=level,
            explanations=explanations,
            explanation_method=self._explainer_kind,
            model_version=self.version,
            detection_mode=self.mode,
            latency_ms=latency,
            summary=summary,
        )
