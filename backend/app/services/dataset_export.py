"""Build a labelled feature dataset for an external training pipeline.

Labels come only from administrator-approved feedback (and, optionally,
active threat-feed indicators labelled as phishing). Unreviewed or rejected
feedback is never used. PhishGuard does not train a model; it only prepares
the data with the same feature extractor that production uses, so a model
trained on it is compatible with the live feature schema.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from phishguard_detection import FEATURE_SCHEMA, FEATURE_SCHEMA_VERSION, extract_features
from phishguard_detection.url_parsing import URLParseError

from ..config import get_settings
from ..models import Feedback, RetrainingJob, ThreatFeed, ThreatIndicator, Verdict, utcnow

FEATURE_NAMES = [f.name for f in FEATURE_SCHEMA]
MAX_FEED_ROWS = 50_000


def eligible_counts(db: Session) -> dict:
    approved = db.execute(
        select(Feedback.kind, func.count(Feedback.id)).where(Feedback.status == "approved").group_by(Feedback.kind)
    ).all()
    counts = {k: n for k, n in approved}
    feed_rows = db.execute(
        select(func.count(ThreatIndicator.id)).join(ThreatFeed, ThreatFeed.id == ThreatIndicator.feed_id)
        .where(ThreatIndicator.active.is_(True), ThreatFeed.enabled.is_(True), ThreatFeed.is_fixture.is_(False))
    ).scalar_one()
    return {
        "approved_false_positive": counts.get("false_positive", 0),
        "approved_false_negative": counts.get("false_negative", 0),
        "pending_feedback_excluded": db.execute(select(func.count(Feedback.id)).where(Feedback.status == "pending")).scalar_one(),
        "threat_feed_indicators": feed_rows,
    }


def _row_from_stored(features: dict | None, schema_version: str) -> list | None:
    if not features or schema_version != FEATURE_SCHEMA_VERSION:
        return None
    if any(name not in features for name in FEATURE_NAMES):
        return None
    return [int(v) if isinstance(v, bool) else v for v in (features[n] for n in FEATURE_NAMES)]


def build_rows(db: Session, include_feedback: bool, include_feeds: bool):
    skipped = {"schema_mismatch_or_no_features": 0, "unparseable": 0}
    rows: list[list] = []
    if include_feedback:
        q = (select(Feedback, Verdict).join(Verdict, Verdict.id == Feedback.verdict_id)
             .where(Feedback.status == "approved"))
        for fb, v in db.execute(q):
            vec = _row_from_stored(v.features, v.feature_schema_version)
            if vec is None:
                skipped["schema_mismatch_or_no_features"] += 1
                continue
            label = 0 if fb.kind == "false_positive" else 1
            rows.append([f"feedback:{fb.id}", "reviewed_feedback", label, *vec])
    if include_feeds:
        q = (select(ThreatIndicator).join(ThreatFeed, ThreatFeed.id == ThreatIndicator.feed_id)
             .where(ThreatIndicator.active.is_(True), ThreatFeed.enabled.is_(True), ThreatFeed.is_fixture.is_(False))
             .limit(MAX_FEED_ROWS))
        for ind in db.execute(q).scalars():
            try:
                fs = extract_features(ind.url_sanitized)
            except URLParseError:
                skipped["unparseable"] += 1
                continue
            rows.append([f"feed:{ind.feed_id}:{ind.id}", "threat_feed_sanitised_url", 1, *fs.vector])
    return rows, skipped


def create_job(db: Session, params: dict, user_id: str) -> RetrainingJob:
    settings = get_settings()
    job = RetrainingJob(created_by=user_id, params=params, status="preparing_dataset")
    db.add(job)
    db.flush()
    rows, skipped = build_rows(db, params.get("include_reviewed_feedback", True), params.get("include_threat_feeds", False))
    labels = {"benign_0": sum(1 for r in rows if r[2] == 0), "phishing_1": sum(1 for r in rows if r[2] == 1)}
    job.dataset_rows = len(rows)
    job.label_counts = {**labels, "skipped": skipped}
    if rows:
        exports = Path(settings.exports_dir)
        exports.mkdir(parents=True, exist_ok=True)
        stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
        path = exports / f"dataset-{stamp}-{job.id[:8]}.csv"
        with path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["sample_id", "source", "label", *FEATURE_NAMES])
            w.writerows(rows)
        meta = {"feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_names": FEATURE_NAMES,
                "label_meaning": {"0": "benign", "1": "phishing"}, "rows": len(rows), "label_counts": labels,
                "skipped": skipped, "created_at": utcnow().isoformat(),
                "notes": ["Labels come only from administrator-approved feedback and, if selected, threat-feed URLs.",
                          "Threat-feed features are computed from sanitised URLs (query values redacted)."]}
        path.with_suffix(".json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        job.dataset_file = path.name
    if not settings.training_command:
        job.status = "training_not_configured"
        job.message = ("Training not configured. " + (
            f"A dataset with {len(rows)} rows was prepared for an external training pipeline."
            if rows else "No eligible labelled data was found; approve feedback before preparing a dataset."))
    else:
        job.status = "dataset_ready"
        job.message = ("Dataset prepared. PhishGuard does not run training commands from the web service; run the "
                       "configured training pipeline on the dataset, then register the resulting model.")
    job.updated_at = utcnow()
    db.flush()
    return job


def safe_export_path(name: str) -> Path | None:
    root = Path(get_settings().exports_dir).resolve()
    if "/" in name or "\\" in name or name.startswith("."):
        return None
    p = (root / name).resolve()
    if p.parent != root or p.is_symlink():
        return None
    return p
