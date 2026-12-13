"""phishguard-pipeline: offline helpers. It deliberately has no 'train' that
does anything: training is outside the scope of this release."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from phishguard_detection.schema import schema_as_dict

EXIT_TRAINING_NOT_CONFIGURED = 3


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="phishguard-pipeline")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("schema", help="print the feature schema as JSON")
    f = sub.add_parser("featurise", help="labelled URL CSV (url,label) -> feature CSV")
    f.add_argument("input", type=Path)
    f.add_argument("output", type=Path)
    m = sub.add_parser("manifest", help="write manifest.json for a model directory containing model.skops")
    m.add_argument("directory", type=Path)
    m.add_argument("--model-id", required=True)
    m.add_argument("--model-version", required=True)
    m.add_argument("--algorithm", required=True)
    m.add_argument("--training-date", required=True)
    m.add_argument("--provenance", required=True)
    m.add_argument("--methodology", required=True)
    m.add_argument("--metrics", required=True, help='JSON, e.g. {"precision":0.9,"recall":0.8,"f1":0.85,"false_positive_rate":0.01}')
    m.add_argument("--threshold", type=float, default=0.5)
    c = sub.add_parser("check", help="validate a model directory against the installed schema")
    c.add_argument("directory", type=Path)
    sub.add_parser("train", help="placeholder: training is not configured in this release")
    args = p.parse_args(argv)

    if args.cmd == "schema":
        print(json.dumps(schema_as_dict(), indent=2))
        return 0
    if args.cmd == "featurise":
        from .features import featurise, iter_labelled_urls

        print(json.dumps(featurise(iter_labelled_urls(args.input), args.output)))
        return 0
    if args.cmd == "manifest":
        from .manifest import write_manifest

        path = write_manifest(args.directory, model_id=args.model_id, model_version=args.model_version,
                              algorithm=args.algorithm, training_date=args.training_date, provenance=args.provenance,
                              methodology=args.methodology, metrics=json.loads(args.metrics), threshold=args.threshold)
        print(path)
        return 0
    if args.cmd == "check":
        from .manifest import check

        result = check(args.directory)
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    if args.cmd == "train":
        print("Training not configured. PhishGuard does not train models in this release; "
              "see docs/ML_TRAINING_HANDOVER.md.", file=sys.stderr)
        return EXIT_TRAINING_NOT_CONFIGURED
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
