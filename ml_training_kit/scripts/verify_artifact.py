#!/usr/bin/env python3
"""Runs the same checks the PhishGuard server runs before it registers and
activates a model, using the server's own code, plus a test prediction.

    python scripts/verify_artifact.py out/my-model-id

Checks: manifest format and fields; model id; feature schema version and the
exact feature names and order; SHA-256 of the artifact; that it loads the way
the server loads it (model.skops with skops' default trusted types only, no
pickle and no custom classes; model.json as PhishGuard tree JSON or XGBoost
JSON, read as data); 35 input features; classes 0 and 1; that every
verification sample is reproduced within 1e-6; metrics present and between 0
and 1 (the server refuses activation otherwise); and a prediction with
per-feature explanations on the sample URLs, done exactly as the server does it.
Exit code 0 means the server would accept the model.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from _common import KIT_ROOT

from phishguard_detection import extract_features
from phishguard_detection.providers.artifacts import _MODEL_ID_RE, ArtifactError, read_manifest, validate_artifact
from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider
from phishguard_detection.verdicts import Thresholds

SERVER_MODEL_THRESHOLDS = Thresholds(suspicious=50, high=80)  # server defaults (Settings -> model thresholds)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("model_dir")
    args = p.parse_args(argv)
    d = Path(args.model_dir)
    ok = True
    try:
        manifest = read_manifest(d)
    except ArtifactError as exc:
        print(f"FAIL manifest: {exc}")
        return 1
    if not _MODEL_ID_RE.match(manifest.model_id):
        print("FAIL model_id: use lower-case letters, digits, '.', '_' or '-' (up to 64)")
        ok = False
    if d.resolve().name != manifest.model_id:
        print(f"FAIL directory name {d.resolve().name!r} must equal model_id {manifest.model_id!r} (the server looks it up by name)")
        ok = False
    report = validate_artifact(d, manifest)
    for m in report.messages:
        print(("ok   " if ("compatible" in m or "matches" in m or "loaded" in m or "read as data" in m
                     or "reproduced" in m or m.endswith(": ok")) else "FAIL ") + m)
    if not report.ok:
        ok = False
    if not report.metrics_ok:
        print("FAIL the server will register this model but refuse to activate it until the metrics and methodology are filled in")
        ok = False
    if not ok:
        return 1

    provider = SklearnDetectionProvider.from_directory(d)
    cases = json.loads((KIT_ROOT / "examples" / "parity_vectors.json").read_text(encoding="utf-8"))["cases"][:8]
    print(f"ok   artifact format: {manifest.artifact_format}")
    if manifest.recommended_thresholds:
        rt = manifest.recommended_thresholds
        print(f"ok   recommended thresholds (shown in the console, not applied): suspicious {rt['suspicious']}, "
              f"high {rt['high']} ({rt.get('selected_on', '?')})")
    print(f"ok   explanation method: {provider._explainer_kind}"
          + ("  (no per-link explanations: see ML_TRAINING_HANDOVER.md, Explainability)" if provider._explainer_kind in ("none", "global_importance") else ""))
    for case in cases:
        r = provider.predict(extract_features(case["url"]), SERVER_MODEL_THRESHOLDS)
        if r.risk_score is None or not 0 <= r.risk_score <= 100:
            print(f"FAIL score out of range for {case['url']}: {r.risk_score}")
            return 1
    print(f"ok   predicted {len(cases)} sample URLs with the server's provider; scores are within 0-100")
    print("PASS: the server's checks accept this model directory.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
