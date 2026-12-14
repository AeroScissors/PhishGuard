"""Exporters that write PhishGuard's data-only model files.

* ``export_sklearn_tree_model``: scikit-learn ``DecisionTreeClassifier``,
  ``RandomForestClassifier``, ``ExtraTreesClassifier`` and binary
  ``GradientBoostingClassifier`` -> ``phishguard-tree-ensemble`` JSON (see
  ``tree_ensemble.py``).
* ``export_xgboost_model``: an XGBoost ``XGBClassifier`` or ``Booster`` -> XGBoost's
  own JSON model format, after checking it is a binary logistic tree model on
  the features of a supported schema version.

Both check, before writing, that the exported model gives the same
probabilities as the trained one, and return verification samples (feature
vectors and expected probabilities) for the manifest. The server recomputes
those samples when it validates the model and refuses it on any difference.

Requires scikit-learn (and xgboost for XGBoost). Training code only; the
server never imports this module.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..schema import feature_names_for_count
from .tree_ensemble import TREE_FORMAT, TREE_FORMAT_VERSION, TreeEnsembleModel

PARITY_TOLERANCE = 1e-6
DEFAULT_SAMPLES = 25


class ExportError(ValueError):
    pass


def _kind(model) -> str:
    from sklearn.ensemble import ExtraTreesClassifier, GradientBoostingClassifier, RandomForestClassifier
    from sklearn.tree import DecisionTreeClassifier

    if isinstance(model, GradientBoostingClassifier):
        return "gradient_boosting"
    if isinstance(model, ExtraTreesClassifier):
        return "extra_trees"
    if isinstance(model, RandomForestClassifier):
        return "random_forest"
    if isinstance(model, DecisionTreeClassifier):
        return "decision_tree"
    raise ExportError(f"{type(model).__name__} cannot be exported to the tree format "
                      "(supported: DecisionTree, RandomForest, ExtraTrees, GradientBoosting classifiers; "
                      "use XGBoost instead of HistGradientBoosting)")


def _tree_dict(tree, value) -> dict:
    t = tree.tree_
    if getattr(t, "n_outputs", 1) != 1:
        raise ExportError("multi-output trees are not supported")
    return {
        "children_left": [int(v) for v in t.children_left],
        "children_right": [int(v) for v in t.children_right],
        "feature": [int(v) if left != -1 else 0 for v, left in zip(t.feature, t.children_left, strict=True)],
        "threshold": [float(v) if left != -1 else 0.0 for v, left in zip(t.threshold, t.children_left, strict=True)],
        "value": [float(v) for v in value],
    }


def sklearn_tree_dict(model) -> dict:
    import numpy as np

    kind = _kind(model)
    names = feature_names_for_count(int(getattr(model, "n_features_in_", -1)))
    if names is None:
        raise ExportError(f"model was trained on {getattr(model, 'n_features_in_', '?')} features, "
                          "which matches no feature schema version (1.0.0: 35, 1.1.0: 63)")
    if list(model.classes_) != [0, 1]:
        raise ExportError(f"model classes must be [0, 1], got {list(model.classes_)}")
    if kind == "gradient_boosting":
        if model.estimators_.shape[1] != 1:
            raise ExportError("only binary GradientBoostingClassifier is supported")
        trees = [_tree_dict(est, est.tree_.value[:, 0, 0]) for est in model.estimators_[:, 0]]
        # The constant initial score: decision_function minus the trees' part.
        probe = np.zeros((4, len(names)))
        probe[1:] = np.random.default_rng(0).random((3, len(names))) * 100
        tree_part = model.learning_rate * np.sum([est.predict(probe) for est in model.estimators_[:, 0]], axis=0)
        base = model.decision_function(probe) - tree_part
        if float(np.ptp(base)) > 1e-9:
            raise ExportError("the model's initial estimator is not constant; use init=None or 'zero'")
        return {"format": TREE_FORMAT, "format_version": TREE_FORMAT_VERSION, "kind": kind,
                "n_features": len(names), "feature_names": list(names),
                "base_value": float(base[0]), "learning_rate": float(model.learning_rate),
                "input_precision": "float32", "trees": trees}
    estimators = [model] if kind == "decision_tree" else list(model.estimators_)
    trees = []
    for est in estimators:
        v = est.tree_.value[:, 0, :]
        totals = v.sum(axis=1)
        if np.any(totals <= 0):
            raise ExportError("tree has a node with no weight")
        # Index of class 1 in the tree's own class list (always [0, 1] here).
        trees.append(_tree_dict(est, v[:, list(est.classes_).index(1)] / totals))
    return {"format": TREE_FORMAT, "format_version": TREE_FORMAT_VERSION, "kind": kind,
            "n_features": len(names), "feature_names": list(names),
            "base_value": 0.0, "learning_rate": 1.0, "input_precision": "float32", "trees": trees}


def _samples(X, proba, n: int) -> list[dict]:
    import numpy as np

    idx = np.linspace(0, len(X) - 1, num=min(n, len(X)), dtype=int)
    return [{"features": [float(v) for v in X[i]], "probability": float(proba[i])} for i in sorted(set(idx.tolist()))]


def export_sklearn_tree_model(model, X_check, out_file: Path, *, n_samples: int = DEFAULT_SAMPLES) -> list[dict]:
    """Write the tree file, check parity on ``X_check`` and return verification samples."""
    import numpy as np

    data = sklearn_tree_dict(model)
    exported = TreeEnsembleModel.from_dict(data)
    X = np.asarray(X_check, dtype=np.float64)
    if X.ndim != 2 or X.shape[1] != data["n_features"] or len(X) == 0:
        raise ExportError(f"X_check must be a non-empty (rows, {data['n_features']}) array")
    expected = model.predict_proba(X)[:, 1]
    got = np.array([exported.predict_proba(row.tolist()) for row in X])
    worst = float(np.max(np.abs(expected - got)))
    if worst > PARITY_TOLERANCE:
        raise ExportError(f"exported model differs from the trained model by up to {worst:.3g}")
    out_file.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    reread = TreeEnsembleModel.from_file(out_file)
    return _samples(X, [reread.predict_proba(row.tolist()) for row in X], n_samples)


def export_xgboost_model(model, X_check, out_file: Path, *, n_samples: int = DEFAULT_SAMPLES) -> list[dict]:
    """Save an XGBoost model as XGBoost JSON, check it and return verification samples."""
    import numpy as np
    import xgboost as xgb

    from .xgboost_model import XGBoostModel

    booster = model.get_booster() if hasattr(model, "get_booster") else model
    if not isinstance(booster, xgb.Booster):
        raise ExportError("expected an XGBClassifier or xgboost.Booster")
    # A model trained with early stopping predicts with the trees up to its best
    # iteration only (XGBClassifier.predict_proba does). Keep just those trees, so
    # the saved file gives the same scores as the model that was evaluated.
    best = getattr(model, "best_iteration", None) if hasattr(model, "get_booster") else None
    if best is not None and best + 1 < booster.num_boosted_rounds():
        booster = booster[: best + 1]
    names = feature_names_for_count(booster.num_features())
    if names is None:
        raise ExportError(f"model was trained on {booster.num_features()} features, "
                          "which matches no feature schema version (1.0.0: 35, 1.1.0: 63)")
    booster.feature_names = list(names)
    if not str(out_file).endswith(".json"):
        raise ExportError("XGBoost models are saved as .json")
    booster.save_model(str(out_file))
    reloaded = XGBoostModel.from_file(out_file)  # same checks as the server
    X = np.asarray(X_check, dtype=np.float64)
    if X.ndim != 2 or X.shape[1] != len(names) or len(X) == 0:
        raise ExportError(f"X_check must be a non-empty (rows, {len(names)}) array")
    expected = booster.predict(xgb.DMatrix(X, feature_names=list(names)))
    got = np.array([reloaded.predict_proba(row.tolist()) for row in X])
    worst = float(np.max(np.abs(expected - got)))
    if worst > PARITY_TOLERANCE:
        raise ExportError(f"saved model differs from the trained model by up to {worst:.3g}")
    return _samples(X, got, n_samples)
