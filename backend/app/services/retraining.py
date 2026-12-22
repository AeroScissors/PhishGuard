"""Built-in retraining: reviewed console feedback + threat feeds -> new model.

`phishguard retrain` (operator CLI, inside the backend container) runs this.
The web service never trains: an API request only prepares a dataset, so a
large fit can never block the API or run with web-request privileges.

What a run does:

1. Collects labelled rows:
   * administrator-approved feedback (false positive -> 0, false negative -> 1),
     using the feature vector stored when the link was checked;
   * optionally, active indicators of enabled, non-fixture threat feeds,
     labelled 1 (original feature vectors captured at ingestion);
   * optionally, a base dataset CSV in the training kit's featurize.py format
     (label, registrable_domain, the schema features) or the console export format.
     Console labels alone are rarely enough to train on, so retraining is
     normally "base dataset + new reviewed labels".
2. Splits by registrable domain into training, validation and test parts
   (two GroupShuffleSplits), so no site is in more than one part.
3. Fits the chosen algorithm (``--algorithm``):
   * logistic_regression (default): balanced LogisticRegression, saved with
     skops and explained as coefficient x value;
   * random_forest, extra_trees, gradient_boosting: scikit-learn trees saved
     in the data-only PhishGuard tree JSON format, explained by exact path
     contributions;
   * xgboost: XGBoost saved in its native JSON format, explained by TreeSHAP.
   No format runs code when it is loaded, and the skops trust list is unchanged.
4. Picks thresholds on the validation part only: the decision threshold with
   the best F1 (unless one is given), and recommended suspicious/high
   thresholds at target false positive rates. The test part is touched once,
   afterwards, to measure precision, recall, F1 and false positive rate at
   those thresholds, also per source and per URL shape.
5. Saves the artifact, manifest.json (with verification samples the server
   recomputes) and metrics.json into a new model directory, validates it with
   the same checks the server applies to any artifact, and registers it. It is
   never activated, and recommended thresholds are never applied: an
   administrator reviews the model and decides.
"""

from __future__ import annotations

import csv
import json
import math
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features
from phishguard_detection.providers.artifacts import (
    MANIFEST_FORMAT_VERSION,
    ArtifactError,
    load_model,
    model_dir,
    read_manifest,
    sha256_file,
    validate_artifact,
)

from ..config import get_settings
from ..models import Feedback, RetrainingJob, ThreatFeed, ThreatIndicator, Verdict, utcnow
from .dataset_export import MAX_FEED_ROWS, _row_from_stored
from .model_registry import active_model, register_model
from .settings_service import get_runtime_settings

ALGORITHMS = {
    # name: (class path written to the manifest, artifact format, model id prefix)
    "logistic_regression": ("sklearn.linear_model._logistic.LogisticRegression", "skops", "lr"),
    "random_forest": ("sklearn.ensemble._forest.RandomForestClassifier", "phishguard_tree_json", "rf"),
    "extra_trees": ("sklearn.ensemble._forest.ExtraTreesClassifier", "phishguard_tree_json", "et"),
    "gradient_boosting": ("sklearn.ensemble._gb.GradientBoostingClassifier", "phishguard_tree_json", "gb"),
    "xgboost": ("xgboost.sklearn.XGBClassifier", "xgboost_json", "xgb"),
}
ALGORITHM = ALGORITHMS["logistic_regression"][0]
DEFAULT_SUSPICIOUS_FPR = 0.05
DEFAULT_HIGH_FPR = 0.01
MAX_BASE_ROWS = 2_000_000
MAX_BASE_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_MIN_PER_CLASS = 50


class RetrainingError(ValueError):
    pass


@dataclass
class LabelledRows:
    labels: list[int] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    row_sources: list[str] = field(default_factory=list)
    vectors: list[list[float]] = field(default_factory=list)
    sources: dict[str, dict[str, int]] = field(default_factory=dict)
    skipped: dict[str, int] = field(default_factory=dict)

    def add(self, source: str, label: int, group: str, vector: list[float]) -> None:
        self.labels.append(label)
        self.groups.append(group)
        self.row_sources.append(source)
        self.vectors.append(vector)
        counts = self.sources.setdefault(source, {"benign_0": 0, "phishing_1": 0})
        counts["phishing_1" if label else "benign_0"] += 1

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1


_BOOL_TEXT = {"true": 1.0, "false": 0.0}


def _to_float(v) -> float:
    # pandas writes bool columns as True/False; accept that as well as 0/1.
    if isinstance(v, str) and v.strip().lower() in _BOOL_TEXT:
        return _BOOL_TEXT[v.strip().lower()]
    return float(v)


def _finite_vector(values) -> list[float] | None:
    try:
        vec = [_to_float(v) for v in values]
    except (TypeError, ValueError):
        return None
    if len(vec) != len(FEATURE_NAMES) or any(not math.isfinite(v) for v in vec):
        return None
    return vec


def collect_console_rows(db: Session, rows: LabelledRows, *, include_feedback: bool, include_feeds: bool) -> None:
    if include_feedback:
        q = (select(Feedback, Verdict).join(Verdict, Verdict.id == Feedback.verdict_id)
             .where(Feedback.status == "approved"))
        for fb, v in db.execute(q):
            stored = v.features or {}
            if v.feature_schema_version != FEATURE_SCHEMA_VERSION or any(n not in stored for n in FEATURE_NAMES):
                rows.skip("feedback_schema_mismatch_or_no_features")
                continue
            vec = _finite_vector(int(stored[n]) if isinstance(stored[n], bool) else stored[n] for n in FEATURE_NAMES)
            if vec is None:
                rows.skip("feedback_bad_values")
                continue
            label = 0 if fb.kind == "false_positive" else 1
            rows.add("reviewed_feedback", label, v.registrable_domain or v.hostname or f"verdict:{v.id}", vec)
    if include_feeds:
        q = (select(ThreatIndicator).join(ThreatFeed, ThreatFeed.id == ThreatIndicator.feed_id)
             .where(ThreatIndicator.active.is_(True), ThreatFeed.enabled.is_(True), ThreatFeed.is_fixture.is_(False))
             .limit(MAX_FEED_ROWS))
        for ind in db.execute(q).scalars():
            stored = _row_from_stored(ind.features, ind.feature_schema_version)
            vec = _finite_vector(stored) if stored is not None else None
            if vec is None:
                rows.skip("feed_schema_mismatch_or_no_features")
                continue
            group = extract_features("https://" + ind.hostname).metadata.get("registrable_domain") or ind.hostname
            rows.add("threat_feed_original_features", 1, group, vec)


def collect_base_rows(path: Path, rows: LabelledRows) -> None:
    """Read a base dataset CSV (featurize.py or console-export format)."""
    if not path.is_file():
        raise RetrainingError(f"base dataset {path} not found")
    if path.stat().st_size > MAX_BASE_BYTES:
        raise RetrainingError("base dataset is larger than the allowed maximum (2 GiB)")
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.reader(fh)
        try:
            header = next(reader)
        except StopIteration as exc:
            raise RetrainingError("base dataset is empty") from exc
        missing = [c for c in ("label", *FEATURE_NAMES) if c not in header]
        if missing:
            raise RetrainingError(f"base dataset is missing columns: {', '.join(missing[:5])}")
        label_i = header.index("label")
        group_i = header.index("registrable_domain") if "registrable_domain" in header else None
        source_i = header.index("source") if "source" in header else None
        feat_i = [header.index(n) for n in FEATURE_NAMES]
        for n, record in enumerate(reader, start=1):
            if n > MAX_BASE_ROWS:
                raise RetrainingError(f"base dataset has more than {MAX_BASE_ROWS} rows")
            if len(record) != len(header) or record[label_i] not in ("0", "1"):
                rows.skip("base_bad_row")
                continue
            vec = _finite_vector(record[i] for i in feat_i)
            if vec is None:
                rows.skip("base_bad_values")
                continue
            group = record[group_i] if group_i is not None and record[group_i] else f"base-row:{n}"
            source = "base_dataset"
            if source_i is not None and record[source_i]:
                source = "base_dataset:" + "".join(c for c in record[source_i][:40] if c.isalnum() or c in "-_.")
            rows.add(source, int(record[label_i]), group, vec)


def _metrics(y_true, proba, threshold: float) -> dict:
    tp = fp = fn = tn = 0
    for t, p in zip(y_true, proba, strict=True):
        pred = 1 if p >= threshold else 0
        if pred and t:
            tp += 1
        elif pred:
            fp += 1
        elif t:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"precision": round(precision, 6), "recall": round(recall, 6), "f1": round(f1, 6),
            "false_positive_rate": round(fpr, 6), "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn}}


def _rate_at(y_true, proba, threshold: float) -> float:
    neg = [p for t, p in zip(y_true, proba, strict=True) if not t]
    return sum(1 for p in neg if p >= threshold) / len(neg) if neg else 0.0


def threshold_for_fpr(y_true, proba, target_fpr: float) -> float:
    """Lowest threshold whose false positive rate on (y_true, proba) is <= target.

    It is put halfway between the highest benign score that must stay below it
    and the next higher score, so a small shift in scores does not move links
    across it. Returns a value strictly inside (0, 1)."""
    negatives = sorted((p for t, p in zip(y_true, proba, strict=True) if not t), reverse=True)
    if not negatives:
        return 0.5
    allowed = int(math.floor(target_fpr * len(negatives)))  # benign links allowed at or above the threshold
    cut = 0.0 if allowed >= len(negatives) else negatives[allowed]
    above = [p for p in proba if p > cut]
    t = (cut + min(above)) / 2 if above else math.nextafter(cut, 1.0)
    return min(max(t, 1e-6), 1 - 1e-6)


def threshold_max_f1(y_true, proba) -> float:
    """Threshold with the best F1, halfway between the lowest flagged score and
    the next lower score."""
    pairs = sorted(zip(proba, y_true, strict=True), reverse=True)
    positives = sum(y_true)
    if not positives:
        return 0.5
    best_f1, best_i, tp, fp = -1.0, 0, 0, 0
    for i, (p, t) in enumerate(pairs):
        tp += t
        fp += 1 - t
        if i + 1 < len(pairs) and pairs[i + 1][0] == p:
            continue
        f1 = 2 * tp / (tp + fp + positives)
        if f1 > best_f1:
            best_f1, best_i = f1, i
    t = (pairs[best_i][0] + pairs[best_i + 1][0]) / 2 if best_i + 1 < len(pairs) else pairs[best_i][0]
    return min(max(t, 1e-6), 1 - 1e-6)


def _shape_index() -> tuple[int, int]:
    return FEATURE_NAMES.index("path_length"), FEATURE_NAMES.index("query_length")


def url_shape(vector) -> str:
    """host_only when the link has no path beyond "/" and no query, else deep."""
    pi, qi = _shape_index()
    return "host_only" if vector[pi] <= 1 and vector[qi] == 0 else "deep"


def _breakdown(y, proba, keys, threshold: float) -> dict:
    out: dict[str, dict] = {}
    for key in sorted(set(keys)):
        idx = [i for i, k in enumerate(keys) if k == key]
        yt = [y[i] for i in idx]
        m = _metrics(yt, [proba[i] for i in idx], threshold)
        c = m["confusion"]
        # A part with no phishing rows has no recall; one with no benign rows no false positive rate.
        if c["tp"] + c["fn"] == 0:
            m["recall"] = m["f1"] = None
        if c["fp"] + c["tn"] == 0:
            m["false_positive_rate"] = None
        if c["tp"] + c["fp"] == 0:
            m["precision"] = m["f1"] = None
        out[key] = {"rows": len(idx), "phishing": sum(yt), "benign": len(yt) - sum(yt), **m}
    return out


XGB_EARLY_STOPPING_ROUNDS = 100


def default_model_id(algorithm: str = "logistic_regression") -> str:
    return f"{ALGORITHMS[algorithm][2]}-retrained-{utcnow().strftime('%Y%m%dt%H%M%S')}"


def _make_estimator(algorithm: str, *, seed: int, n_estimators: int | None, max_depth: int | None, y_train):
    from sklearn.ensemble import ExtraTreesClassifier, GradientBoostingClassifier, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression

    if algorithm == "logistic_regression":
        return LogisticRegression(max_iter=5_000, class_weight="balanced", random_state=seed)
    if algorithm in ("random_forest", "extra_trees"):
        cls = RandomForestClassifier if algorithm == "random_forest" else ExtraTreesClassifier
        # max_leaf_nodes bounds the size of the JSON artifact and of each prediction.
        return cls(n_estimators=n_estimators or 200, max_depth=max_depth, max_leaf_nodes=2048, min_samples_leaf=2,
                   class_weight="balanced_subsample", n_jobs=-1, random_state=seed)
    if algorithm == "gradient_boosting":
        return GradientBoostingClassifier(n_estimators=n_estimators or 300, max_depth=max_depth or 3,
                                          learning_rate=0.1, subsample=0.8, random_state=seed)
    if algorithm == "xgboost":
        try:
            import xgboost as xgb
        except ImportError as exc:
            raise RetrainingError("xgboost is not installed (install the detection package's [xgboost] extra)") from exc
        neg, pos = int((y_train == 0).sum()), int((y_train == 1).sum())
        # The architecture selected in round 5 (xgb-multisource-v1): deep trees with a
        # small learning rate, stopped early on the validation part (see _fit).
        return xgb.XGBClassifier(n_estimators=n_estimators or 3000, max_depth=max_depth or 12, learning_rate=0.05,
                                 min_child_weight=4, reg_lambda=3.0, subsample=0.8, colsample_bytree=0.8,
                                 tree_method="hist", objective="binary:logistic", eval_metric="aucpr",
                                 early_stopping_rounds=XGB_EARLY_STOPPING_ROUNDS,
                                 scale_pos_weight=(neg / pos) if pos else 1.0, n_jobs=-1, random_state=seed)
    raise RetrainingError(f"unknown algorithm {algorithm!r}; choose one of: {', '.join(ALGORITHMS)}")


def run_retraining(
    db: Session,
    *,
    user_id: str | None = None,
    base_dataset: Path | None = None,
    include_feedback: bool = True,
    include_feeds: bool = False,
    model_id: str | None = None,
    algorithm: str = "logistic_regression",
    test_size: float = 0.2,
    val_size: float = 0.2,
    seed: int = 0,
    threshold: float | None = None,
    suspicious_fpr: float = DEFAULT_SUSPICIOUS_FPR,
    high_fpr: float = DEFAULT_HIGH_FPR,
    n_estimators: int | None = None,
    max_depth: int | None = None,
    min_per_class: int = DEFAULT_MIN_PER_CLASS,
) -> RetrainingJob:
    """Train, pick thresholds on validation, test once, save and register. Never activates."""
    if algorithm not in ALGORITHMS:
        raise RetrainingError(f"unknown algorithm {algorithm!r}; choose one of: {', '.join(ALGORITHMS)}")
    model_id = model_id or default_model_id(algorithm)
    params = {"mode": "built_in_retraining", "algorithm": algorithm, "artifact_format": ALGORITHMS[algorithm][1],
              "include_reviewed_feedback": include_feedback, "include_threat_feeds": include_feeds,
              "base_dataset": base_dataset.name if base_dataset else None, "model_id": model_id,
              "test_size": test_size, "val_size": val_size, "seed": seed,
              "threshold": threshold if threshold is not None else "best F1 on validation",
              "suspicious_fpr": suspicious_fpr, "high_fpr": high_fpr, "n_estimators": n_estimators,
              "max_depth": max_depth, "min_per_class": min_per_class}
    job = RetrainingJob(created_by=user_id, params=params, status="training")
    db.add(job)
    db.flush()
    try:
        result = _train(db, job, model_id=model_id, algorithm=algorithm, base_dataset=base_dataset,
                        include_feedback=include_feedback, include_feeds=include_feeds, test_size=test_size,
                        val_size=val_size, seed=seed, threshold=threshold, suspicious_fpr=suspicious_fpr,
                        high_fpr=high_fpr, n_estimators=n_estimators, max_depth=max_depth,
                        min_per_class=min_per_class)
    except RetrainingError as exc:
        job.status = "insufficient_data" if "not enough" in str(exc) else "failed"
        job.message = str(exc)
    except ArtifactError as exc:
        job.status = "failed"
        job.message = f"The trained model failed validation: {exc}"
    else:
        job.status = "trained_registered"
        job.message = (f"Model {model_id} ({algorithm}) was trained, its thresholds were picked on validation sites, "
                       "it was measured once on held-out test sites and it was registered. It is not active: review "
                       "its metrics, then activate it in the console. Recommended thresholds are not applied.")
        job.params = {**params, "result": result}
    job.updated_at = utcnow()
    db.flush()
    return job


COMPARISON_MAX_ROWS = 20_000


def compare_with_active(db: Session, X_test, y_test, p_test, new_threshold: float) -> dict:
    """Score the same held-out test sites with the model that is active now, so an
    administrator can compare before activating the new one. Never fails retraining."""
    current = active_model(db)
    if current is None:
        return {"active_model": None,
                "note": "No model is active, so the rule-based engine decides verdicts. It works on the full "
                        "address rather than on feature vectors and is not scored here."}
    try:
        directory = model_dir(get_settings().models_dir, current.id)
        engine = load_model(directory, read_manifest(directory))
        if hasattr(engine, "vector_for"):  # a stacked model also reads the address text, which retraining rows do not keep
            return {"active_model": current.id,
                    "note": "The active model also reads the address text, and the retraining data holds feature "
                            "vectors only, so it is not scored here. Compare the two with a labelled list of addresses "
                            "(scripts/evaluate_model.py)."}
        n = min(len(y_test), COMPARISON_MAX_ROWS)
        old = [float(engine.predict_proba([float(v) for v in X_test[i]])) for i in range(n)]
        t_console = get_runtime_settings(db).model_thresholds.suspicious / 100
        at = {}
        for label, t in (("at_console_suspicious_threshold", t_console), ("at_new_model_suspicious_threshold", new_threshold)):
            at[label] = {"threshold": round(t, 6), "active_model": _metrics(y_test[:n], old, t),
                         "new_model": _metrics(y_test[:n], p_test[:n], t)}
        return {"active_model": current.id, "rows": n, **at,
                "note": "Same held-out test sites for both models. The active model may have been trained on some of "
                        "these sites, which would make it look better than it is."}
    except Exception as exc:  # noqa: BLE001 - the comparison is informational
        return {"active_model": current.id, "error": f"the active model could not be scored: {exc}"}


def _split(np, X, y, groups, *, test_size: float, val_size: float, seed: int):
    from sklearn.model_selection import GroupShuffleSplit

    rest, test = next(GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed).split(X, y, groups))
    inner = val_size / (1 - test_size)
    tr, va = next(GroupShuffleSplit(n_splits=1, test_size=inner, random_state=seed + 1)
                  .split(X[rest], y[rest], groups[rest]))
    return rest[tr], rest[va], test


def _train(db: Session, job: RetrainingJob, *, model_id: str, algorithm: str, base_dataset: Path | None,
           include_feedback: bool, include_feeds: bool, test_size: float, val_size: float, seed: int,
           threshold: float | None, suspicious_fpr: float, high_fpr: float, n_estimators: int | None,
           max_depth: int | None, min_per_class: int) -> dict:
    if not (0 < test_size < 1 and 0 < val_size < 1 and test_size + val_size < 0.9):
        raise RetrainingError("test_size and val_size must be between 0 and 1 and leave at least 10% for training")
    if threshold is not None and not 0 < threshold < 1:
        raise RetrainingError("threshold must be between 0 and 1")
    if not 0 < high_fpr < suspicious_fpr < 1:
        raise RetrainingError("the target false positive rates must satisfy 0 < high_fpr < suspicious_fpr < 1")
    for name, value in (("n_estimators", n_estimators), ("max_depth", max_depth)):
        if value is not None and not 1 <= value <= 10_000:
            raise RetrainingError(f"{name} must be between 1 and 10000")
    settings = get_settings()
    target = model_dir(settings.models_dir, model_id)  # validates the id
    if target.exists():
        raise RetrainingError(f"a model directory named {model_id} already exists")
    class_path, artifact_format, _ = ALGORITHMS[algorithm]

    try:
        import numpy as np
        from skops.io import dump, get_untrusted_types
    except ImportError as exc:  # pragma: no cover - the image installs these
        raise RetrainingError(f"training libraries are not installed ({exc})") from exc

    rows = LabelledRows()
    collect_console_rows(db, rows, include_feedback=include_feedback, include_feeds=include_feeds)
    if base_dataset is not None:
        collect_base_rows(base_dataset, rows)
    counts = {"benign_0": rows.labels.count(0), "phishing_1": rows.labels.count(1)}
    job.dataset_rows = len(rows.labels)
    job.label_counts = {**counts, "by_source": rows.sources, "skipped": rows.skipped}
    if min(counts.values()) < min_per_class:
        raise RetrainingError(
            f"not enough labelled data: {counts['benign_0']} benign and {counts['phishing_1']} phishing rows "
            f"(at least {min_per_class} of each are needed). Approve more feedback, enable threat feeds, "
            "or supply a base dataset.")

    X = np.asarray(rows.vectors, dtype=np.float64)
    y = np.asarray(rows.labels, dtype=int)
    groups = np.asarray(rows.groups)
    sources = rows.row_sources
    train_idx, val_idx, test_idx = _split(np, X, y, groups, test_size=test_size, val_size=val_size, seed=seed)
    for part, idx in (("training", train_idx), ("validation", val_idx), ("test", test_idx)):
        part_counts = (int((y[idx] == 0).sum()), int((y[idx] == 1).sum()))
        if min(part_counts) == 0:
            raise RetrainingError(f"not enough labelled data: the {part} part has {part_counts[0]} benign and "
                                  f"{part_counts[1]} phishing rows after splitting by site")
    g_tr, g_va, g_te = (set(groups[i]) for i in (train_idx, val_idx, test_idx))
    shared = len(g_tr & g_va) + len(g_tr & g_te) + len(g_va & g_te)

    model = _make_estimator(algorithm, seed=seed, n_estimators=n_estimators, max_depth=max_depth,
                            y_train=y[train_idx])
    if algorithm == "xgboost":
        # Early stopping watches the validation part, which also picks the thresholds;
        # the test part stays unused until the final measurement.
        model.fit(X[train_idx], y[train_idx], eval_set=[(X[val_idx], y[val_idx])], verbose=False)
    else:
        model.fit(X[train_idx], y[train_idx])
    pos = list(model.classes_).index(1)
    p_val = model.predict_proba(X[val_idx])[:, pos].tolist()
    y_val = y[val_idx].tolist()

    # Thresholds come from validation only.
    decision = threshold if threshold is not None else threshold_max_f1(y_val, p_val)
    suspicious_t = threshold_for_fpr(y_val, p_val, suspicious_fpr)
    high_t = threshold_for_fpr(y_val, p_val, high_fpr)
    if not suspicious_t < high_t:
        high_t = min(1 - 1e-6, math.nextafter(suspicious_t, 1.0))
    recommended = {"suspicious": round(suspicious_t, 6), "high": round(high_t, 6), "selected_on": "validation",
                   "method": (f"lowest thresholds with validation false positive rate <= {suspicious_fpr:g} "
                              f"(suspicious) and <= {high_fpr:g} (high)")}
    if not 0 < recommended["suspicious"] < recommended["high"] < 1:
        recommended = None  # degenerate validation scores; the console defaults stay in use

    # The test part is used once, now.
    p_test = model.predict_proba(X[test_idx])[:, pos].tolist()
    y_test = y[test_idx].tolist()
    measured = _metrics(y_test, p_test, decision)
    src_test = [sources[i] for i in test_idx]
    shape_test = [url_shape(X[i]) for i in test_idx]
    evaluation = {
        "decision_threshold": round(decision, 6),
        "decision_threshold_selected_on": "given by operator" if threshold is not None else "validation (best F1)",
        "validation_at_decision": _metrics(y_val, p_val, decision),
        "validation_fpr_at_recommended": None if recommended is None else {
            "suspicious": round(_rate_at(y_val, p_val, recommended["suspicious"]), 6),
            "high": round(_rate_at(y_val, p_val, recommended["high"]), 6)},
        "test_at_decision": measured,
        "test_at_recommended": None if recommended is None else {
            "suspicious": _metrics(y_test, p_test, recommended["suspicious"]),
            "high": _metrics(y_test, p_test, recommended["high"])},
        "test_by_source_at_decision": _breakdown(y_test, p_test, src_test, decision),
        "test_by_url_shape_at_decision": _breakdown(y_test, p_test, shape_test, decision),
    }
    evaluation["comparison_with_active_model"] = compare_with_active(
        db, X[test_idx], y_test, p_test, recommended["suspicious"] if recommended else decision)
    split = {"rows": int(len(y)), "train_rows": int(len(train_idx)), "validation_rows": int(len(val_idx)),
             "test_rows": int(len(test_idx)), "test_phishing_share": round(float(y[test_idx].mean()), 6),
             "split": "GroupShuffleSplit by registrable domain into train/validation/test", "shared_domains": shared}

    sources_text = "; ".join(f"{src}: {c['benign_0']} benign, {c['phishing_1']} phishing" for src, c in sorted(rows.sources.items()))
    provenance = (f"Built-in PhishGuard retraining (job {job.id}). Rows by source: {sources_text}."
                  + (f" Base dataset file: {base_dataset.name}." if base_dataset else "")
                  + (" Threat-feed rows use original feature vectors captured before URL sanitisation." if include_feeds else ""))
    methodology = (f"{algorithm} on the {len(FEATURE_NAMES)} features of feature schema {FEATURE_SCHEMA_VERSION}. Sites split by registrable domain (seed {seed}): "
                   f"{split['train_rows']} training, {split['validation_rows']} validation and {split['test_rows']} "
                   f"test rows, {shared} sites in more than one part. Decision threshold "
                   f"{evaluation['decision_threshold']} ({evaluation['decision_threshold_selected_on']}); recommended "
                   "thresholds picked on validation. Metrics measured once on the test part at the decision threshold. "
                   "Not evaluated on an independent dataset by this command.")

    settings.models_dir.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=settings.models_dir))
    try:
        check_rows = X[test_idx]
        if artifact_format == "skops":
            artifact = staging / "model.skops"
            dump(model, artifact)
            untrusted = get_untrusted_types(file=str(artifact))
            if untrusted:
                raise ArtifactError(f"saved model contains untrusted types: {untrusted}")
            step = max(1, len(check_rows) // 25)
            samples = [{"features": [float(v) for v in row], "probability": float(model.predict_proba([row])[0][pos])}
                       for row in check_rows[::step][:25]]
        else:
            from phishguard_detection.providers.tree_export import (
                ExportError,
                export_sklearn_tree_model,
                export_xgboost_model,
            )

            artifact = staging / "model.json"
            try:
                if artifact_format == "xgboost_json":
                    samples = export_xgboost_model(model, check_rows, artifact)
                else:
                    samples = export_sklearn_tree_model(model, check_rows, artifact)
            except ExportError as exc:
                raise ArtifactError(str(exc)) from exc
        manifest = {
            "format_version": MANIFEST_FORMAT_VERSION, "model_id": model_id, "model_version": "1.0.0",
            "algorithm": class_path, "artifact_format": artifact_format, "artifact_file": artifact.name,
            "artifact_sha256": sha256_file(artifact), "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "feature_names": list(FEATURE_NAMES), "training_date": date.today().isoformat(),
            "dataset_provenance": provenance,
            "metrics": {k: measured[k] for k in ("precision", "recall", "f1", "false_positive_rate")},
            "evaluation_methodology": methodology, "decision_threshold": evaluation["decision_threshold"],
            "verification_samples": samples,
        }
        if recommended is not None:
            manifest["recommended_thresholds"] = recommended
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (staging / "metrics.json").write_text(json.dumps({"algorithm": algorithm, **split, **evaluation,
                                                          "recommended_thresholds": recommended}, indent=2) + "\n",
                                              encoding="utf-8")
        report = validate_artifact(staging, read_manifest(staging))
        if not report.ok:
            raise ArtifactError("; ".join(report.messages))
        staging.rename(target)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    registered = register_model(db, model_id)
    if not registered["ok"]:
        raise ArtifactError("; ".join(registered["messages"]))
    return {"model_id": model_id, "algorithm": algorithm, "artifact_format": artifact_format, **split,
            **{k: measured[k] for k in ("precision", "recall", "f1", "false_positive_rate", "confusion")},
            "decision_threshold": evaluation["decision_threshold"], "recommended_thresholds": recommended,
            "test_by_source_at_decision": evaluation["test_by_source_at_decision"],
            "test_by_url_shape_at_decision": evaluation["test_by_url_shape_at_decision"],
            "comparison_with_active_model": evaluation["comparison_with_active_model"]}
