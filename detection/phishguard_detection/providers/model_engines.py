"""The loaded form of each supported model format.

Every engine answers two questions for one feature vector: the phishing
probability, and how each feature moved this link's score. Engines are built
only by ``artifacts.load_model`` after the integrity and format checks.

| Format | Models | Explanation method |
|---|---|---|
| ``skops`` | scikit-learn estimators that skops trusts by default (in practice linear models such as LogisticRegression) | ``linear_contribution``: coefficient x feature value, in log-odds |
| ``phishguard_tree_json`` | DecisionTree, RandomForest, ExtraTrees, GradientBoosting (scikit-learn) | ``tree_path_contribution``: per-link Saabas path contributions, in probability (forests) or log-odds (boosting) |
| ``xgboost_json`` | XGBoost gbtree, binary:logistic | ``tree_shap``: XGBoost's exact TreeSHAP values, in log-odds |
| ``xgboost_char_stack`` | the same XGBoost model with a character model's score as a 64th input | ``tree_shap`` over all 64 inputs, in log-odds |
"""

from __future__ import annotations

from ..schema import FEATURE_NAMES, feature_names_for_count


class SkopsEngine:
    """A scikit-learn estimator loaded through skops with trusted types only."""

    format = "skops"

    def __init__(self, model) -> None:
        self.model = model
        n = int(getattr(model, "n_features_in_", len(FEATURE_NAMES)))
        names = feature_names_for_count(n)
        if names is None:
            raise ValueError(f"model expects {n} features, which matches no supported feature schema")
        self.feature_names = names
        self._phish_index = list(model.classes_).index(1)
        self._explainer = None
        self.explanation_method = self._init_explainer()
        self.explanation_units = "log_odds" if self.explanation_method == "linear_contribution" else ""

    def _init_explainer(self) -> str:
        try:
            import shap  # noqa: F401
        except ImportError:
            shap = None
        if shap is not None and (hasattr(self.model, "estimators_") or hasattr(self.model, "tree_")):
            try:
                self._explainer = shap.TreeExplainer(self.model)
                return "shap_tree"
            except Exception:  # noqa: BLE001 - fall back to cheaper explanations
                self._explainer = None
        if hasattr(self.model, "coef_"):
            return "linear_contribution"
        if hasattr(self.model, "feature_importances_"):
            return "global_importance"
        return "none"

    def predict_proba(self, vector: list[float]) -> float:
        return float(self.model.predict_proba([self._inputs(vector)])[0][self._phish_index])

    def _inputs(self, vector: list[float]) -> list[float]:
        # A model trained on an older schema reads the first n values.
        if len(vector) < len(self.feature_names):
            raise ValueError("wrong number of features")
        return list(vector[: len(self.feature_names)])

    def contributions(self, vector: list[float]) -> list[tuple[str, float, float]]:
        vector = self._inputs(vector)
        names = self.feature_names
        kind = self.explanation_method
        if kind == "shap_tree" and self._explainer is not None:
            values = self._explainer.shap_values([vector])
            row = values[self._phish_index][0] if isinstance(values, list) else values[0]
            if getattr(row, "ndim", 1) > 1:
                row = row[:, self._phish_index]
            return [(n, float(c), v) for n, c, v in zip(names, row, vector, strict=True)]
        if kind == "linear_contribution":
            coef = self.model.coef_[0]
            return [(n, float(c) * v, v) for n, c, v in zip(names, coef, vector, strict=True)]
        if kind == "global_importance":
            return [(n, float(c), v) for n, c, v in zip(names, self.model.feature_importances_, vector, strict=True)]
        return []


class TreeJsonEngine:
    format = "phishguard_tree_json"
    explanation_method = "tree_path_contribution"

    def __init__(self, model) -> None:
        self.model = model
        self.explanation_units = model.output_space

    def predict_proba(self, vector: list[float]) -> float:
        return self.model.predict_proba(vector)

    @property
    def feature_names(self) -> tuple[str, ...]:
        return self.model.feature_names

    def contributions(self, vector: list[float]) -> list[tuple[str, float, float]]:
        _, contrib = self.model.contributions(vector)
        names = self.model.feature_names
        return [(n, c, v) for n, c, v in zip(names, contrib, vector[: len(names)], strict=True)]


class XGBoostEngine:
    format = "xgboost_json"
    explanation_method = "tree_shap"
    explanation_units = "log_odds"

    def __init__(self, model) -> None:
        self.model = model

    def predict_proba(self, vector: list[float]) -> float:
        return self.model.predict_proba(vector)

    @property
    def feature_names(self) -> tuple[str, ...]:
        return self.model.feature_names

    def contributions(self, vector: list[float]) -> list[tuple[str, float, float]]:
        _, contrib = self.model.contributions(vector)
        names = self.model.feature_names
        return [(n, c, v) for n, c, v in zip(names, contrib, vector[: len(names)], strict=True)]


class XGBoostCharEngine(XGBoostEngine):
    """XGBoost on the 63 schema features plus the character model's score (``char_model.py``)."""

    format = "xgboost_char_stack"

    def __init__(self, model, cnn) -> None:
        super().__init__(model)
        self.cnn = cnn

    def vector_for(self, features) -> list[float]:
        """The 64 inputs for a FeatureSet: its vector and the character model's score for its text."""
        from .char_model import text_for

        return list(features.vector) + [self.cnn.score(text_for(features))]
