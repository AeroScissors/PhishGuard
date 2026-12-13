#!/usr/bin/env python3
"""Scores URLs with a model directory exactly as the PhishGuard server does.

    python scripts/predict_example.py out/my-model-id "https://login.example.test/verify"

Prints the score (predict_proba for class 1 x 100), the risk level under the
server's default model thresholds (suspicious at 50, high at 80) and the
explanations the console and the warning page would show. The real server
then applies policy on top (administrator lists and threat feeds win over the
model), which this example does not do.
"""

from __future__ import annotations

import argparse
import json
import sys

from _common import serving_form

from phishguard_detection import URLParseError, extract_features
from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider
from phishguard_detection.verdicts import Thresholds


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("model_dir")
    p.add_argument("urls", nargs="+")
    p.add_argument("--suspicious", type=float, default=50)
    p.add_argument("--high", type=float, default=80)
    args = p.parse_args(argv)
    provider = SklearnDetectionProvider.from_directory(__import__("pathlib").Path(args.model_dir))
    thresholds = Thresholds(suspicious=args.suspicious, high=args.high)
    for url in args.urls:
        try:
            features = extract_features(serving_form(url))
        except URLParseError as exc:
            print(json.dumps({"url": url, "error": str(exc)}))
            continue
        r = provider.predict(features, thresholds)
        print(json.dumps({"url": url, "model": r.model_version, "prediction": r.prediction, "risk_score": r.risk_score,
                          "score_type": r.score_type.value, "risk_level": r.risk_level.value, "summary": r.summary,
                          "explanation_method": r.explanation_method, "explanations": r.explanations}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
