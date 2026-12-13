#!/usr/bin/env python3
"""An example training run that produces a PhishGuard-compatible model.

    python scripts/train_example.py features.csv out/my-model-id

It is a starting point, not a recommended model: choose the algorithm,
hyper-parameters and threshold from your own experiments. It refuses to run on
fewer than 2,000 rows unless --allow-small is given, so that it is not run on
the format examples by mistake.

What it does:
  1. Reads featurize.py output (label, registrable_domain, 35 features).
  2. Splits by registrable domain, so no site is on both sides (GroupShuffleSplit).
  3. Fits the classifier on the training part only.
  4. Measures precision, recall, F1 and false positive rate on the held-out part
     at --threshold, and writes them to metrics.json with the split details.
  5. Saves model.skops (skops, never pickle) and checks it loads with skops'
     default trusted types, as the server requires.
Then fill in provenance and run make_manifest.py.

--dry-run reads and splits the data and prints the counts without fitting.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import _common  # noqa: F401  (puts the kit on the import path)

import numpy as np
import pandas as pd

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION

MIN_ROWS = 2_000


def build_model(name: str, seed: int):
    if name == "random_forest":
        from sklearn.ensemble import RandomForestClassifier
        return RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced_subsample",
                                      n_jobs=-1, random_state=seed)
    if name == "extra_trees":
        from sklearn.ensemble import ExtraTreesClassifier
        return ExtraTreesClassifier(n_estimators=400, min_samples_leaf=2, class_weight="balanced", n_jobs=-1, random_state=seed)
    if name == "logistic_regression":
        # Plain LogisticRegression (no Pipeline): the server explains a linear model as
        # coefficient x raw feature value, so a scaler inside a Pipeline would hide the
        # coefficients from it. Scale-sensitive features are why trees are the default.
        from sklearn.linear_model import LogisticRegression
        return LogisticRegression(max_iter=5_000, class_weight="balanced", random_state=seed)
    raise SystemExit(f"unknown algorithm {name}")


def metrics_at(y_true: np.ndarray, proba: np.ndarray, threshold: float) -> dict:
    pred = (proba >= threshold).astype(int)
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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("features_csv")
    p.add_argument("model_dir", help="output directory; its name should be the model id")
    p.add_argument("--algorithm", choices=["random_forest", "extra_trees", "logistic_regression"], default="random_forest")
    p.add_argument("--test-size", type=float, default=0.2)
    p.add_argument("--threshold", type=float, default=0.5, help="probability threshold for the reported metrics")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--allow-small", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)

    df = pd.read_csv(args.features_csv)
    missing = [c for c in ("label", *FEATURE_NAMES) if c not in df.columns]
    if missing:
        print(f"missing columns: {', '.join(missing[:5])}", file=sys.stderr)
        return 2
    if len(df) < MIN_ROWS and not args.allow_small:
        print(f"only {len(df)} rows; refusing to train on fewer than {MIN_ROWS} (use --allow-small to override)", file=sys.stderr)
        return 2
    X = df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64)  # plain array, the way the server calls the model
    y = df["label"].to_numpy(dtype=int)
    if set(np.unique(y)) != {0, 1}:
        print("labels must contain both 0 and 1", file=sys.stderr)
        return 2
    groups = df["registrable_domain"].fillna("").astype(str).to_numpy() if "registrable_domain" in df.columns else None

    from sklearn.model_selection import GroupShuffleSplit, train_test_split
    if groups is not None:
        train_idx, test_idx = next(GroupShuffleSplit(n_splits=1, test_size=args.test_size, random_state=args.seed).split(X, y, groups))
        split = "GroupShuffleSplit by registrable domain"
    else:
        train_idx, test_idx = train_test_split(np.arange(len(y)), test_size=args.test_size, stratify=y, random_state=args.seed)
        split = "stratified random split (no registrable_domain column: sites may appear on both sides)"
    summary = {"rows": int(len(y)), "train_rows": int(len(train_idx)), "test_rows": int(len(test_idx)),
               "test_phishing_share": round(float(y[test_idx].mean()), 6), "split": split}
    if groups is not None:
        summary["shared_domains"] = len(set(groups[train_idx]) & set(groups[test_idx]))
    if args.dry_run:
        print(json.dumps({"dry_run": True, **summary}, indent=2))
        return 0

    model = build_model(args.algorithm, args.seed).fit(X[train_idx], y[train_idx])
    if list(model.classes_) != [0, 1]:
        print(f"unexpected classes {model.classes_}", file=sys.stderr)
        return 1
    proba = model.predict_proba(X[test_idx])[:, 1]
    result = metrics_at(y[test_idx], proba, args.threshold)

    out = Path(args.model_dir)
    out.mkdir(parents=True, exist_ok=True)
    from skops.io import dump, get_untrusted_types
    dump(model, out / "model.skops")
    untrusted = get_untrusted_types(file=str(out / "model.skops"))
    if untrusted:
        print(f"model.skops contains types the server will refuse: {untrusted}", file=sys.stderr)
        return 1
    (out / "metrics.json").write_text(json.dumps({
        "feature_schema_version": FEATURE_SCHEMA_VERSION, "algorithm": f"{type(model).__module__}.{type(model).__name__}",
        "threshold": args.threshold, **summary, **result}, indent=2), encoding="utf-8")
    print(json.dumps({"model": str(out / "model.skops"), **summary, **result}, indent=2))
    print("Next: describe the data and the evaluation, then run scripts/make_manifest.py", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
