#!/usr/bin/env python3
"""Writes manifest.json next to the model artifact, then runs the server's own checks.

    python scripts/make_manifest.py out/my-model-id \
        --model-version 1.0.0 --training-date 2027-01-15 \
        --provenance "Which corpus, its licence, collection dates, how labels were made" \
        --methodology "Split method, test size and class balance, leakage controls, threshold" \
        --metrics out/my-model-id/metrics.json

The model id is the directory name. The artifact (model.skops or model.json),
its format, the decision threshold and the recommended thresholds are read
from the metrics file that train_example.py wrote; verification samples from
verification_samples.json next to it (required for the JSON formats: the
server recomputes every one and refuses the model on any difference).
Metrics come from the metrics file (or any JSON with precision, recall, f1 and
false_positive_rate between 0 and 1). This script never computes or invents
metrics.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import _common  # noqa: F401

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from phishguard_detection.providers.artifacts import (
    _MODEL_ID_RE,
    ARTIFACT_FORMATS,
    REQUIRED_METRICS,
    ArtifactError,
    read_manifest,
    sha256_file,
    validate_artifact,
)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("model_dir")
    p.add_argument("--model-version", required=True)
    p.add_argument("--training-date", required=True, help="YYYY-MM-DD")
    p.add_argument("--provenance", required=True)
    p.add_argument("--methodology", required=True)
    p.add_argument("--metrics", required=True, help="JSON file with precision, recall, f1, false_positive_rate")
    p.add_argument("--threshold", type=float, default=None, help="defaults to the threshold in the metrics file, else 0.5")
    p.add_argument("--artifact-format", choices=sorted(ARTIFACT_FORMATS), default=None,
                   help="defaults to the metrics file's artifact_format, else skops for model.skops")
    args = p.parse_args(argv)

    d = Path(args.model_dir)
    if not _MODEL_ID_RE.match(d.resolve().name):
        print("the directory name is the model id: use lower-case letters, digits, '.', '_' or '-' (up to 64)", file=sys.stderr)
        return 2
    m = json.loads(Path(args.metrics).read_text(encoding="utf-8"))
    metrics = {k: m[k] for k in REQUIRED_METRICS if k in m}
    missing = [k for k in REQUIRED_METRICS if k not in metrics]
    if missing:
        print(f"metrics file is missing: {', '.join(missing)}", file=sys.stderr)
        return 2

    fmt = args.artifact_format or m.get("artifact_format") or ("skops" if (d / "model.skops").is_file() else None)
    if fmt not in ARTIFACT_FORMATS:
        print("cannot tell the artifact format: pass --artifact-format", file=sys.stderr)
        return 2
    artifact = d / ("model.skops" if fmt == "skops" else "model.json")
    if not artifact.is_file():
        print(f"{artifact} not found", file=sys.stderr)
        return 2

    if m.get("algorithm"):
        algorithm = str(m["algorithm"])
    elif fmt == "skops":
        from skops.io import load
        model = load(str(artifact), trusted=[])
        algorithm = f"{type(model).__module__}.{type(model).__name__}"
    else:
        print("the metrics file has no 'algorithm': add the estimator's class path to it", file=sys.stderr)
        return 2

    samples_file = d / "verification_samples.json"
    samples = json.loads(samples_file.read_text(encoding="utf-8")) if samples_file.is_file() else []
    if fmt != "skops" and not samples:
        print(f"{samples_file} is missing: the server requires verification samples for {fmt} models "
              "(train_example.py writes them)", file=sys.stderr)
        return 2

    manifest = {
        "format_version": 1, "model_id": d.resolve().name, "model_version": args.model_version,
        "algorithm": algorithm, "artifact_format": fmt, "artifact_file": artifact.name,
        "artifact_sha256": sha256_file(artifact), "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES), "training_date": args.training_date,
        "dataset_provenance": args.provenance, "metrics": metrics, "evaluation_methodology": args.methodology,
        "decision_threshold": args.threshold if args.threshold is not None else float(m.get("threshold", 0.5)),
    }
    if samples:
        manifest["verification_samples"] = samples
    if m.get("recommended_thresholds"):
        manifest["recommended_thresholds"] = m["recommended_thresholds"]
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    try:
        report = validate_artifact(d, read_manifest(d))
    except ArtifactError as exc:
        print(f"FAIL manifest: {exc}", file=sys.stderr)
        return 1
    print("\n".join(report.messages))
    if not (report.ok and report.metrics_ok):
        print("The server would not activate this model. Fix the problems above.", file=sys.stderr)
        return 1
    print(f"Wrote {d / 'manifest.json'}. Next: python scripts/verify_artifact.py {d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
