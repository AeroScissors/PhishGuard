"""Built-in retraining: reviewed console feedback + threat feeds -> new model.

`phishguard retrain` (operator CLI, inside the backend container) runs this.
The web service never trains: an API request only prepares a dataset, so a
large fit can never block the API or run with web-request privileges.

What a run does:

1. Collects labelled rows:
   * administrator-approved feedback (false positive -> 0, false negative -> 1),
     using the feature vector stored when the link was checked;
   * optionally, active indicators of enabled, non-fixture threat feeds,
     labelled 1 (features computed from the sanitised feed URL);
   * optionally, a base dataset CSV in the training kit's featurize.py format
     (label, registrable_domain, 35 features) or the console export format.
     Console labels alone are rarely enough to train on, so retraining is
     normally "base dataset + new reviewed labels".
2. Splits by registrable domain (GroupShuffleSplit), so no site is on both
   sides of the split.
3. Fits the same recipe as the lr-baseline-v1 model: plain LogisticRegression
   with balanced class weights (kept plain so the server can explain it as
   coefficient x value).
4. Measures precision, recall, F1 and false positive rate on the held-out
   part at the decision threshold. These are real held-out measurements, and
   the manifest says exactly what they were measured on.
5. Saves model.skops (skops, never pickle) and manifest.json into a new model
   directory, validates it with the same checks the server applies to any
   artifact, and registers it. It is never activated: an administrator must
   still review it and confirm activation in the console.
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
    model_dir,
    read_manifest,
    sha256_file,
    validate_artifact,
)
from phishguard_detection.url_parsing import URLParseError

from ..config import get_settings
from ..models import Feedback, RetrainingJob, ThreatFeed, ThreatIndicator, Verdict, utcnow
from .dataset_export import MAX_FEED_ROWS
from .model_registry import register_model

ALGORITHM = "sklearn.linear_model._logistic.LogisticRegression"
MAX_BASE_ROWS = 2_000_000
MAX_BASE_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_MIN_PER_CLASS = 50


class RetrainingError(ValueError):
    pass


@dataclass
class LabelledRows:
    labels: list[int] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    vectors: list[list[float]] = field(default_factory=list)
    sources: dict[str, dict[str, int]] = field(default_factory=dict)
    skipped: dict[str, int] = field(default_factory=dict)

    def add(self, source: str, label: int, group: str, vector: list[float]) -> None:
        self.labels.append(label)
        self.groups.append(group)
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
            try:
                fs = extract_features(ind.url_sanitized)
            except URLParseError:
                rows.skip("feed_unparseable")
                continue
            rows.add("threat_feed_sanitised_url", 1, fs.metadata.get("registrable_domain") or ind.hostname, fs.vector)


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
            rows.add("base_dataset", int(record[label_i]), group, vec)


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


def default_model_id() -> str:
    return f"lr-retrained-{utcnow().strftime('%Y%m%dt%H%M%S')}"


def run_retraining(
    db: Session,
    *,
    user_id: str | None = None,
    base_dataset: Path | None = None,
    include_feedback: bool = True,
    include_feeds: bool = False,
    model_id: str | None = None,
    test_size: float = 0.2,
    seed: int = 0,
    threshold: float = 0.5,
    min_per_class: int = DEFAULT_MIN_PER_CLASS,
) -> RetrainingJob:
    """Train, evaluate, save and register a new model. Never activates it."""
    model_id = model_id or default_model_id()
    params = {"mode": "built_in_retraining", "include_reviewed_feedback": include_feedback,
              "include_threat_feeds": include_feeds, "base_dataset": base_dataset.name if base_dataset else None,
              "model_id": model_id, "test_size": test_size, "seed": seed, "threshold": threshold,
              "min_per_class": min_per_class}
    job = RetrainingJob(created_by=user_id, params=params, status="training")
    db.add(job)
    db.flush()
    try:
        result = _train(db, job, model_id=model_id, base_dataset=base_dataset, include_feedback=include_feedback,
                        include_feeds=include_feeds, test_size=test_size, seed=seed, threshold=threshold,
                        min_per_class=min_per_class)
    except RetrainingError as exc:
        job.status = "insufficient_data" if "not enough" in str(exc) else "failed"
        job.message = str(exc)
    except ArtifactError as exc:
        job.status = "failed"
        job.message = f"The trained model failed validation: {exc}"
    else:
        job.status = "trained_registered"
        job.message = (f"Model {model_id} was trained, evaluated on held-out sites and registered. "
                       "It is not active: review its metrics, then activate it in the console.")
        job.params = {**params, "result": result}
    job.updated_at = utcnow()
    db.flush()
    return job


def _train(db: Session, job: RetrainingJob, *, model_id: str, base_dataset: Path | None, include_feedback: bool,
           include_feeds: bool, test_size: float, seed: int, threshold: float, min_per_class: int) -> dict:
    if not 0 < test_size < 1:
        raise RetrainingError("test_size must be between 0 and 1")
    if not 0 < threshold < 1:
        raise RetrainingError("threshold must be between 0 and 1")
    settings = get_settings()
    target = model_dir(settings.models_dir, model_id)  # validates the id
    if target.exists():
        raise RetrainingError(f"a model directory named {model_id} already exists")

    try:
        import numpy as np
        from skops.io import dump, get_untrusted_types
        from sklearn.linear_model import LogisticRegression
        from sklearn.model_selection import GroupShuffleSplit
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
    train_idx, test_idx = next(GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed).split(X, y, groups))
    for part, idx in (("training", train_idx), ("held-out", test_idx)):
        part_counts = (int((y[idx] == 0).sum()), int((y[idx] == 1).sum()))
        if min(part_counts) == 0:
            raise RetrainingError(f"not enough labelled data: the {part} part has {part_counts[0]} benign and "
                                  f"{part_counts[1]} phishing rows after splitting by site")
    shared = len(set(groups[train_idx]) & set(groups[test_idx]))

    model = LogisticRegression(max_iter=5_000, class_weight="balanced", random_state=seed).fit(X[train_idx], y[train_idx])
    proba = model.predict_proba(X[test_idx])[:, list(model.classes_).index(1)]
    measured = _metrics(y[test_idx].tolist(), proba.tolist(), threshold)
    split = {"rows": int(len(y)), "train_rows": int(len(train_idx)), "test_rows": int(len(test_idx)),
             "test_phishing_share": round(float(y[test_idx].mean()), 6),
             "split": "GroupShuffleSplit by registrable domain", "shared_domains": shared}

    sources_text = "; ".join(f"{src}: {c['benign_0']} benign, {c['phishing_1']} phishing" for src, c in sorted(rows.sources.items()))
    provenance = (f"Built-in PhishGuard retraining (job {job.id}). Rows by source: {sources_text}."
                  + (f" Base dataset file: {base_dataset.name}." if base_dataset else "")
                  + (" Threat-feed rows use features of sanitised feed URLs (query values redacted)." if include_feeds else ""))
    methodology = (f"LogisticRegression with balanced class weights on the 35 schema features. GroupShuffleSplit by "
                   f"registrable domain, seed {seed}, {round(test_size * 100)}% of sites held out ({split['test_rows']} "
                   f"rows, {shared} sites shared). Metrics measured on the held-out part at threshold {threshold}. "
                   "Not evaluated on an independent dataset by this command.")

    settings.models_dir.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=settings.models_dir))
    try:
        artifact = staging / "model.skops"
        dump(model, artifact)
        untrusted = get_untrusted_types(file=str(artifact))
        if untrusted:
            raise ArtifactError(f"saved model contains untrusted types: {untrusted}")
        manifest = {
            "format_version": MANIFEST_FORMAT_VERSION, "model_id": model_id, "model_version": "1.0.0",
            "algorithm": ALGORITHM, "artifact_file": "model.skops", "artifact_sha256": sha256_file(artifact),
            "feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_names": list(FEATURE_NAMES),
            "training_date": date.today().isoformat(), "dataset_provenance": provenance,
            "metrics": {k: measured[k] for k in ("precision", "recall", "f1", "false_positive_rate")},
            "evaluation_methodology": methodology, "decision_threshold": threshold,
        }
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (staging / "metrics.json").write_text(json.dumps({"threshold": threshold, **split, **measured}, indent=2) + "\n",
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
    return {"model_id": model_id, **split, **measured}
