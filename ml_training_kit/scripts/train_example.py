#!/usr/bin/env python3
"""An example training run that produces a PhishGuard-compatible model.

    python scripts/train_example.py features.csv out/my-model-id --algorithm xgboost

It is a starting point, not a recommended model: choose the algorithm,
hyper-parameters and thresholds from your own experiments. It refuses to run
on fewer than 2,000 rows unless --allow-small is given, so that it is not run
on the format examples by mistake.

Algorithms and the format each is saved in (the server accepts only these):
  logistic_regression  model.skops  (skops, trusted types only)
  random_forest        model.json   (PhishGuard tree JSON: data only, no code)
  extra_trees          model.json   (PhishGuard tree JSON)
  gradient_boosting    model.json   (PhishGuard tree JSON)
  xgboost              model.json   (XGBoost's own JSON format)
scikit-learn tree models must NOT be saved with skops: the server refuses
their internal Tree type, and that refusal is deliberate.

What it does:
  1. Reads featurize.py output (label, registrable_domain, optional source,
     63 features of schema 1.1.0). --per-domain-cap keeps at most N rows per site and label.
  2. Splits by registrable domain into train / validation / test, so no site
     is in two parts.
  3. Fits the model on the training part only. --disable-features sets the
     named features to 0 for training; the server still computes them, but the
     model cannot use them (a linear coefficient or a tree split on a constant
     column is 0 / never taken).
  4. Picks thresholds on the validation part only: the decision threshold
     (best F1 unless --threshold is given) and recommended suspicious/high
     thresholds at the target false positive rates.
  5. Measures the test part once, at those thresholds, overall, per source and
     per URL shape (host_only vs deep), and writes metrics.json.
  6. Saves the artifact in the right format, re-loads it with the server's
     code and writes verification_samples.json: probabilities the server will
     recompute before it accepts the model.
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

from _training import ALGORITHMS, build_model, evaluate_part, metrics_at, select_thresholds, split_by_site, url_shape
from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION

MIN_ROWS = 2_000


def load_features(path: str, *, per_domain_cap: int | None, seed: int):
    df = pd.read_csv(path)
    missing = [c for c in ("label", *FEATURE_NAMES) if c not in df.columns]
    if missing:
        raise SystemExit(f"missing columns: {', '.join(missing[:5])}")
    if "source" not in df.columns:
        df["source"] = "all"
    df["source"] = df["source"].fillna("unknown").astype(str)
    if per_domain_cap and "registrable_domain" in df.columns:
        df = (df.sample(frac=1.0, random_state=seed)
                .groupby(["registrable_domain", "label"], dropna=False, sort=False).head(per_domain_cap)
                .sort_index())
    for name in FEATURE_NAMES:  # pandas may read bool columns as True/False
        if df[name].dtype == bool:
            df[name] = df[name].astype(int)
    return df.reset_index(drop=True)


def save_model(model, algorithm: str, out: Path, X_check) -> tuple[str, list]:
    """Write the artifact in the format the server accepts and return
    (artifact file name, verification samples)."""
    fmt = ALGORITHMS[algorithm]
    if fmt == "skops":
        from skops.io import dump, get_untrusted_types
        dump(model, out / "model.skops")
        untrusted = get_untrusted_types(file=str(out / "model.skops"))
        if untrusted:
            raise SystemExit(f"model.skops contains types the server will refuse: {untrusted}")
        step = max(1, len(X_check) // 25)
        rows = X_check[::step][:25]
        proba = model.predict_proba(rows)[:, 1]
        return "model.skops", [{"features": [float(v) for v in r], "probability": float(p)} for r, p in zip(rows, proba, strict=True)]
    from phishguard_detection.providers.tree_export import export_sklearn_tree_model, export_xgboost_model
    if fmt == "xgboost_json":
        return "model.json", export_xgboost_model(model, X_check, out / "model.json")
    return "model.json", export_sklearn_tree_model(model, X_check, out / "model.json")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("features_csv")
    p.add_argument("model_dir", help="output directory; its name should be the model id")
    p.add_argument("--algorithm", choices=list(ALGORITHMS), default="xgboost")
    p.add_argument("--test-size", type=float, default=0.2)
    p.add_argument("--val-size", type=float, default=0.2)
    p.add_argument("--threshold", type=float, default=None, help="decision threshold (default: best F1 on validation)")
    p.add_argument("--suspicious-fpr", type=float, default=0.05)
    p.add_argument("--high-fpr", type=float, default=0.01)
    p.add_argument("--n-estimators", type=int, default=None)
    p.add_argument("--max-depth", type=int, default=None)
    p.add_argument("--per-domain-cap", type=int, default=None, help="keep at most N rows per site and label")
    p.add_argument("--disable-features", default="", help="comma-separated feature names to set to 0 for training")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--allow-small", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)

    if not (0 < args.high_fpr < args.suspicious_fpr < 1):
        print("need 0 < --high-fpr < --suspicious-fpr < 1", file=sys.stderr)
        return 2
    disabled = [f.strip() for f in args.disable_features.split(",") if f.strip()]
    unknown = [f for f in disabled if f not in FEATURE_NAMES]
    if unknown:
        print(f"unknown features: {', '.join(unknown)}", file=sys.stderr)
        return 2

    df = load_features(args.features_csv, per_domain_cap=args.per_domain_cap, seed=args.seed)
    if len(df) < MIN_ROWS and not args.allow_small:
        print(f"only {len(df)} rows; refusing to train on fewer than {MIN_ROWS} (use --allow-small to override)", file=sys.stderr)
        return 2
    X_full = df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64)  # plain array, the way the server calls the model
    y = df["label"].to_numpy(dtype=int)
    if set(np.unique(y)) != {0, 1}:
        print("labels must contain both 0 and 1", file=sys.stderr)
        return 2
    groups = df["registrable_domain"].fillna("").astype(str).to_numpy() if "registrable_domain" in df.columns else None
    sources = df["source"].to_numpy()
    shapes = np.array([url_shape(v) for v in X_full])
    X = X_full.copy()
    for f in disabled:
        X[:, FEATURE_NAMES.index(f)] = 0.0

    tr, va, te, split = split_by_site(X, y, groups, test_size=args.test_size, val_size=args.val_size, seed=args.seed)
    summary = {"rows": int(len(y)), "train_rows": int(len(tr)), "validation_rows": int(len(va)),
               "test_rows": int(len(te)), "test_phishing_share": round(float(y[te].mean()), 6), "split": split,
               "per_domain_cap": args.per_domain_cap, "disabled_features": disabled}
    if groups is not None:
        g = [set(groups[i]) for i in (tr, va, te)]
        summary["shared_domains"] = len(g[0] & g[1]) + len(g[0] & g[2]) + len(g[1] & g[2])
    counts = pd.DataFrame({"source": sources, "label": y, "shape": shapes}).value_counts().sort_index()
    summary["rows_by_source_label_shape"] = [
        {"source": s, "label": int(lab), "shape": sh, "rows": int(n)} for (s, lab, sh), n in counts.items()]
    for part, idx in (("training", tr), ("validation", va), ("test", te)):
        if len(set(y[idx])) < 2:
            print(f"the {part} part has only one class after splitting by site", file=sys.stderr)
            return 2
    if args.dry_run:
        print(json.dumps({"dry_run": True, **summary}, indent=2))
        return 0

    model = build_model(args.algorithm, args.seed, n_estimators=args.n_estimators, max_depth=args.max_depth,
                        y_train=y[tr]).fit(X[tr], y[tr])
    if list(model.classes_) != [0, 1]:
        print(f"unexpected classes {model.classes_}", file=sys.stderr)
        return 1
    p_val = model.predict_proba(X[va])[:, 1]
    thresholds = select_thresholds(y[va], p_val, suspicious_fpr=args.suspicious_fpr, high_fpr=args.high_fpr,
                                   decision=args.threshold)
    validation = evaluate_part(y[va], p_val, sources[va], shapes[va], thresholds)
    p_test = model.predict_proba(X[te])[:, 1]  # the test part is used once, here
    test = evaluate_part(y[te], p_test, sources[te], shapes[te], thresholds)
    headline = metrics_at(y[te], p_test, thresholds["decision_threshold"])

    out = Path(args.model_dir)
    out.mkdir(parents=True, exist_ok=True)
    # Verification samples come from test rows, with disabled features at the
    # values the server will compute (the model ignores them either way).
    artifact, samples = save_model(model, args.algorithm, out, X_full[te])
    (out / "verification_samples.json").write_text(json.dumps(samples) + "\n", encoding="utf-8")
    result = {
        "feature_schema_version": FEATURE_SCHEMA_VERSION, "algorithm": f"{type(model).__module__}.{type(model).__name__}",
        "algorithm_name": args.algorithm, "artifact_format": ALGORITHMS[args.algorithm], "artifact_file": artifact,
        "threshold": thresholds["decision_threshold"], **thresholds, **summary, **headline,
        "validation": validation, "test": test,
        "note": "Thresholds were picked on validation only. Test metrics are measured once, at those thresholds.",
    }
    (out / "metrics.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    brief = {k: {m: v[m] for m in ("rows", "recall", "false_positive_rate")}
             for k, v in test["decision"]["by_source"].items()}
    shapes_brief = {k: {m: v[m] for m in ("rows", "recall", "false_positive_rate")}
                    for k, v in test["decision"]["by_url_shape"].items()}
    print(json.dumps({"model": str(out / artifact), "decision_threshold": thresholds["decision_threshold"],
                      "recommended_thresholds": thresholds["recommended_thresholds"], **headline,
                      "test_by_source": brief, "test_by_url_shape": shapes_brief}, indent=2))
    print("Next: describe the data and the evaluation, then run scripts/make_manifest.py", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
