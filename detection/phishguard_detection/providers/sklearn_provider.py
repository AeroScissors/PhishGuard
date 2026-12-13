"""scikit-learn model provider.

Loads a registered, integrity-checked skops artifact and returns predictions
with per-feature explanations. SHAP is used when installed; otherwise linear
models report coefficient x value contributions and tree ensembles report
global feature importances (clearly labelled as not URL-specific).
"""

from __future__ import annotations

import time
from pathlib import Path

from ..features import FeatureSet
from ..schema import FEATURE_NAMES
from ..verdicts import RiskLevel, Thresholds, classify_score
from .artifacts import ModelManifest, load_skops_model, read_manifest
from .base import DetectionMode, DetectionProvider, ProviderResult, ScoreType

TOP_EXPLANATIONS = 6


class SklearnDetectionProvider(DetectionProvider):
    mode = DetectionMode.TRAINED_MODEL

    def __init__(self, model, manifest: ModelManifest) -> None:
        self._model = model
        self._manifest = manifest
        self._phish_index = list(model.classes_).index(1)
        self._explainer = None
        self._explainer_kind = self._init_explainer()

    @classmethod
    def from_directory(cls, directory: Path) -> "SklearnDetectionProvider":
        manifest = read_manifest(directory)
        model = load_skops_model(directory, manifest)
        return cls(model, manifest)

    @property
    def version(self) -> str:
        return f"{self._manifest.model_id}@{self._manifest.model_version}"

    @property
    def manifest(self) -> ModelManifest:
        return self._manifest

    def _init_explainer(self) -> str:
        try:
            import shap  # noqa: F401
        except ImportError:
            shap = None
        if shap is not None and (hasattr(self._model, "estimators_") or hasattr(self._model, "tree_")):
            try:
                import shap as _shap

                self._explainer = _shap.TreeExplainer(self._model)
                return "shap_tree"
            except Exception:  # noqa: BLE001 - fall back to cheaper explanations
                self._explainer = None
        if hasattr(self._model, "coef_"):
            return "linear_contribution"
        if hasattr(self._model, "feature_importances_"):
            return "global_importance"
        return "none"

    def _explain(self, vector: list[float]) -> list[dict]:
        contributions: list[tuple[str, float, float]] = []
        if self._explainer_kind == "shap_tree" and self._explainer is not None:
            values = self._explainer.shap_values([vector])
            row = values[self._phish_index][0] if isinstance(values, list) else values[0]
            if getattr(row, "ndim", 1) > 1:
                row = row[:, self._phish_index]
            contributions = [(n, float(c), v) for n, c, v in zip(FEATURE_NAMES, row, vector, strict=True)]
        elif self._explainer_kind == "linear_contribution":
            coef = self._model.coef_[0]
            contributions = [(n, float(c) * v, v) for n, c, v in zip(FEATURE_NAMES, coef, vector, strict=True)]
        elif self._explainer_kind == "global_importance":
            contributions = [(n, float(c), v) for n, c, v in zip(FEATURE_NAMES, self._model.feature_importances_, vector, strict=True)]
        contributions.sort(key=lambda t: -abs(t[1]))
        out = []
        for name, contrib, value in contributions[:TOP_EXPLANATIONS]:
            if contrib == 0:
                continue
            if self._explainer_kind == "global_importance":
                text = f"{name} is one of the features this model relies on most (global importance, not specific to this link)."
            else:
                text = f"{name} = {value:g} {'increased' if contrib > 0 else 'decreased'} the model's risk estimate."
            out.append({"feature": name, "value": value, "contribution": round(contrib, 6), "explanation": text})
        return out

    def predict(self, features: FeatureSet, thresholds: Thresholds) -> ProviderResult:
        start = time.perf_counter()
        vector = features.vector
        proba = float(self._model.predict_proba([vector])[0][self._phish_index])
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
            summary = f"The trained model estimates a {score:.0f}% phishing likelihood."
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
