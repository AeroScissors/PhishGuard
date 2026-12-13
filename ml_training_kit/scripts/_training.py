"""Shared training helpers for train_example.py and ablation.py.

Split by site into train / validation / test, fit one of the supported
algorithms, pick thresholds on validation only, and measure. The PhishGuard
server's built-in retraining (`phishguard retrain`) follows the same recipe.
"""

from __future__ import annotations

import math

import numpy as np

import _common  # noqa: F401  (puts the kit on the import path)

from phishguard_detection import FEATURE_NAMES

# algorithm -> artifact format the server accepts for it
ALGORITHMS = {
    "logistic_regression": "skops",
    "random_forest": "phishguard_tree_json",
    "extra_trees": "phishguard_tree_json",
    "gradient_boosting": "phishguard_tree_json",
    "xgboost": "xgboost_json",
}

_PATH_I = FEATURE_NAMES.index("path_length")
_QUERY_I = FEATURE_NAMES.index("query_length")


def url_shape(vector) -> str:
    """host_only: no path beyond "/" and no query. deep: anything else."""
    return "host_only" if vector[_PATH_I] <= 1 and vector[_QUERY_I] == 0 else "deep"


def build_model(name: str, seed: int, *, n_estimators: int | None = None, max_depth: int | None = None,
                y_train=None, n_jobs: int = -1):
    if name == "logistic_regression":
        # Plain LogisticRegression (no Pipeline): the server explains a linear model as
        # coefficient x raw feature value, so a scaler inside a Pipeline would hide it.
        from sklearn.linear_model import LogisticRegression
        return LogisticRegression(max_iter=5_000, class_weight="balanced", random_state=seed)
    if name in ("random_forest", "extra_trees"):
        from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
        cls = RandomForestClassifier if name == "random_forest" else ExtraTreesClassifier
        # max_leaf_nodes keeps the JSON artifact and each server-side prediction small.
        return cls(n_estimators=n_estimators or 200, max_depth=max_depth, max_leaf_nodes=2048, min_samples_leaf=2,
                   class_weight="balanced_subsample", n_jobs=n_jobs, random_state=seed)
    if name == "gradient_boosting":
        from sklearn.ensemble import GradientBoostingClassifier
        return GradientBoostingClassifier(n_estimators=n_estimators or 300, max_depth=max_depth or 3,
                                          learning_rate=0.1, subsample=0.8, random_state=seed)
    if name == "xgboost":
        import xgboost as xgb
        y_train = np.asarray(y_train) if y_train is not None else None
        neg = int((y_train == 0).sum()) if y_train is not None else 1
        pos = int((y_train == 1).sum()) if y_train is not None else 1
        return xgb.XGBClassifier(n_estimators=n_estimators or 400, max_depth=max_depth or 6, learning_rate=0.1,
                                 subsample=0.8, colsample_bytree=0.8, tree_method="hist", objective="binary:logistic",
                                 scale_pos_weight=(neg / pos) if pos else 1.0, n_jobs=n_jobs, random_state=seed)
    raise SystemExit(f"unknown algorithm {name}; choose one of: {', '.join(ALGORITHMS)}")


def split_by_site(X, y, groups, *, test_size: float, val_size: float, seed: int):
    """Train / validation / test index arrays with no site in two parts."""
    from sklearn.model_selection import GroupShuffleSplit, train_test_split

    if groups is None:
        idx = np.arange(len(y))
        rest, test = train_test_split(idx, test_size=test_size, stratify=y, random_state=seed)
        tr, va = train_test_split(rest, test_size=val_size / (1 - test_size), stratify=y[rest], random_state=seed + 1)
        return tr, va, test, "stratified random split (no registrable_domain column: sites may appear in several parts)"
    rest, test = next(GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed).split(X, y, groups))
    tr, va = next(GroupShuffleSplit(n_splits=1, test_size=val_size / (1 - test_size), random_state=seed + 1)
                  .split(X[rest], y[rest], groups[rest]))
    return rest[tr], rest[va], test, "GroupShuffleSplit by registrable domain into train/validation/test"


def metrics_at(y_true, proba, threshold: float) -> dict:
    y_true = np.asarray(y_true)
    pred = (np.asarray(proba) >= threshold).astype(int)
    tp = int(((pred == 1) & (y_true == 1)).sum())
    fp = int(((pred == 1) & (y_true == 0)).sum())
    fn = int(((pred == 0) & (y_true == 1)).sum())
    tn = int(((pred == 0) & (y_true == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"precision": round(precision, 6), "recall": round(recall, 6), "f1": round(f1, 6),
            "false_positive_rate": round(fpr, 6), "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn}}


def threshold_for_fpr(y_true, proba, target_fpr: float) -> float:
    """Lowest threshold whose false positive rate on these scores is <= target.

    The threshold is put halfway between the highest benign score that must
    stay below it and the next higher score, so a small shift in scores does not
    move links across it; the validation counts are the same either way."""
    p = np.asarray(proba, dtype=float)
    neg = np.sort(p[np.asarray(y_true) == 0])[::-1]
    if len(neg) == 0:
        return 0.5
    allowed = int(math.floor(target_fpr * len(neg)))
    cut = 0.0 if allowed >= len(neg) else float(neg[allowed])
    above = p[p > cut]
    t = (cut + float(above.min())) / 2 if len(above) else math.nextafter(cut, 1.0)
    return min(max(t, 1e-6), 1 - 1e-6)


def threshold_max_f1(y_true, proba) -> float:
    """Threshold with the best F1 on these scores, halfway between the lowest
    flagged score and the next lower score."""
    y = np.asarray(y_true)
    p = np.asarray(proba, dtype=float)
    order = np.argsort(-p, kind="stable")
    p, y = p[order], y[order]
    positives = int(y.sum())
    if positives == 0:
        return 0.5
    tp = np.cumsum(y)
    fp = np.cumsum(1 - y)
    last = np.r_[p[1:] != p[:-1], True]  # last index of each tied score
    f1 = np.where(last, 2 * tp / (tp + fp + positives), -1)
    best = int(np.argmax(f1))
    t = (p[best] + p[best + 1]) / 2 if best + 1 < len(p) else p[best]
    return float(min(max(t, 1e-6), 1 - 1e-6))


def select_thresholds(y_val, p_val, *, suspicious_fpr: float, high_fpr: float, decision: float | None) -> dict:
    """Decision threshold (best F1 unless given) and recommended suspicious/high
    thresholds at target false positive rates, all from validation data only."""
    d = decision if decision is not None else threshold_max_f1(y_val, p_val)
    s = threshold_for_fpr(y_val, p_val, suspicious_fpr)
    h = threshold_for_fpr(y_val, p_val, high_fpr)
    if not s < h:
        h = min(1 - 1e-6, math.nextafter(s, 1.0))
    rec = {"suspicious": round(s, 6), "high": round(h, 6), "selected_on": "validation",
           "method": f"lowest thresholds with validation false positive rate <= {suspicious_fpr:g} (suspicious) "
                     f"and <= {high_fpr:g} (high)"}
    if not 0 < rec["suspicious"] < rec["high"] < 1:
        rec = None
    return {"decision_threshold": round(d, 6),
            "decision_threshold_selected_on": "given" if decision is not None else "validation (best F1)",
            "recommended_thresholds": rec}


def breakdown(y, proba, keys, threshold: float) -> dict:
    y = np.asarray(y)
    proba = np.asarray(proba)
    keys = np.asarray(keys)
    out = {}
    for k in sorted(set(keys.tolist())):
        m = keys == k
        entry = {"rows": int(m.sum()), "phishing": int(y[m].sum()), "benign": int((1 - y[m]).sum()),
                 **metrics_at(y[m], proba[m], threshold)}
        _undefined_to_none(entry)
        out[str(k)] = entry
    return out


def _undefined_to_none(entry: dict) -> None:
    """A part with no phishing rows has no recall; one with no benign rows has no
    false positive rate. Report those as null rather than 0."""
    c = entry["confusion"]
    if c["tp"] + c["fn"] == 0:
        entry["recall"] = None
        entry["f1"] = None
    if c["fp"] + c["tn"] == 0:
        entry["false_positive_rate"] = None
    if c["tp"] + c["fp"] == 0:
        entry["precision"] = None
        entry["f1"] = None


def evaluate_part(y, proba, sources, shapes, thresholds: dict) -> dict:
    """Metrics at the decision threshold and at the recommended thresholds,
    overall, per source and per URL shape."""
    rec = thresholds["recommended_thresholds"]
    points = {"decision": thresholds["decision_threshold"]}
    if rec:
        points["recommended_suspicious"] = rec["suspicious"]
        points["recommended_high"] = rec["high"]
    return {name: {"threshold": t, "all": metrics_at(y, proba, t),
                   "by_source": breakdown(y, proba, sources, t), "by_url_shape": breakdown(y, proba, shapes, t)}
            for name, t in points.items()}
