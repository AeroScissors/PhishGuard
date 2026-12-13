#!/usr/bin/env python3
"""Creates a TOOLCHAIN TEST FIXTURE, not a model: a scikit-learn
DummyClassifier that predicts the same probability for every URL. It exists
only to try verify_artifact.py and predict_example.py before a real model is
trained. Never register it on a real server.

    python scripts/make_test_fixture.py /tmp/toolchain-test-fixture
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import _common  # noqa: F401

import numpy as np

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from phishguard_detection.providers.artifacts import sha256_file


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("model_dir")
    args = p.parse_args(argv)
    from sklearn.dummy import DummyClassifier
    from skops.io import dump

    d = Path(args.model_dir)
    d.mkdir(parents=True, exist_ok=True)
    X = np.zeros((4, len(FEATURE_NAMES)))
    y = np.array([0, 0, 1, 1])
    fixture = DummyClassifier(strategy="prior").fit(X, y)  # no learning: always predicts the class shares
    dump(fixture, d / "model.skops")
    manifest = {
        "format_version": 1, "model_id": d.resolve().name, "model_version": "0.0.0-fixture",
        "algorithm": "sklearn.dummy.DummyClassifier", "artifact_file": "model.skops",
        "artifact_sha256": sha256_file(d / "model.skops"), "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES), "training_date": "2026-01-01",
        "dataset_provenance": "TOOLCHAIN TEST FIXTURE: four rows of zeros, no data, not a model",
        "metrics": {"precision": 0, "recall": 0, "f1": 0, "false_positive_rate": 0},
        "evaluation_methodology": "TOOLCHAIN TEST FIXTURE: not evaluated; the metrics are zeros, not measurements",
        "decision_threshold": 0.5,
    }
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote a toolchain test fixture (not a model) to {d}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
