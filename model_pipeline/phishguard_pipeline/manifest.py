from __future__ import annotations

import json
from pathlib import Path

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from phishguard_detection.providers.artifacts import read_manifest, sha256_file, validate_artifact

REQUIRED_METRICS = ("precision", "recall", "f1", "false_positive_rate")


def write_manifest(directory: Path, *, model_id: str, model_version: str, algorithm: str, training_date: str,
                   provenance: str, methodology: str, metrics: dict, threshold: float = 0.5) -> Path:
    """Writes manifest.json next to model.skops. Metrics must come from the
    operator's own evaluation; this function never computes or invents them."""
    missing = [m for m in REQUIRED_METRICS if m not in metrics]
    if missing:
        raise ValueError(f"metrics missing: {', '.join(missing)}")
    artifact = directory / "model.skops"
    if not artifact.is_file():
        raise FileNotFoundError(artifact)
    manifest = {
        "format_version": 1, "model_id": model_id, "model_version": model_version, "algorithm": algorithm,
        "artifact_file": "model.skops", "artifact_sha256": sha256_file(artifact),
        "feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_names": list(FEATURE_NAMES),
        "training_date": training_date, "dataset_provenance": provenance, "metrics": metrics,
        "evaluation_methodology": methodology, "decision_threshold": threshold,
    }
    path = directory / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return path


def check(directory: Path) -> dict:
    manifest = read_manifest(directory)
    report = validate_artifact(directory, manifest)
    return {"ok": report.ok, "compatible": report.compatible, "integrity_ok": report.integrity_ok,
            "metrics_ok": report.metrics_ok, "messages": report.messages}
