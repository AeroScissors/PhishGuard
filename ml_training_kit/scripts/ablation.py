#!/usr/bin/env python3
"""Measures what disabling groups of features does, on validation data only.

    python scripts/ablation.py features.csv --algorithm xgboost --out ablation.json

For each feature group (and for "none", the full model) it trains the same
algorithm with that group set to 0, picks the decision threshold on the
validation part, and reports validation precision, recall, F1 and false
positive rate, overall, per source and per URL shape. The test part is never
touched, so you can use the result to choose which features to disable and
still report honest test metrics afterwards with train_example.py.

Groups (see feature_schema.json):
  length     url_length, hostname_length, path_length, query_length,
             digit_count, special_char_count, url_entropy, subdomain_count,
             path_depth, query_param_count, percent_encoded_count
  scheme     uses_https
  shape      path_length, query_length, path_depth, query_param_count
  host       has_ip_host, ip_obfuscated, is_ipv6_host, has_nonstandard_port,
             punycode_label_count, mixed_script_host, tld_is_high_abuse,
             is_url_shortener
  brand      every feature whose name starts with brand_
  keywords   every feature whose name contains keyword
  lr-multisource-v2  the 14 features that lr-multisource-v2 disabled
--groups picks a subset; --extra-group NAME=f1,f2 adds your own.
"""

from __future__ import annotations

import argparse
import json
import sys

import _common  # noqa: F401

import numpy as np

from _training import ALGORITHMS, build_model, evaluate_part, select_thresholds, split_by_site, url_shape
from phishguard_detection import FEATURE_NAMES
from train_example import load_features

GROUPS = {
    "length": ["url_length", "hostname_length", "path_length", "query_length", "digit_count", "special_char_count",
               "url_entropy", "subdomain_count", "path_depth", "query_param_count", "percent_encoded_count"],
    "scheme": ["uses_https"],
    "shape": ["path_length", "query_length", "path_depth", "query_param_count"],
    "host": ["has_ip_host", "ip_obfuscated", "is_ipv6_host", "has_nonstandard_port", "punycode_label_count",
             "mixed_script_host", "tld_is_high_abuse", "is_url_shortener"],
    "brand": [f for f in FEATURE_NAMES if f.startswith("brand_")],
    "keywords": [f for f in FEATURE_NAMES if "keyword" in f],
    "lr-multisource-v2": ["url_length", "path_length", "query_length", "digit_count", "special_char_count",
                          "url_entropy", "ip_obfuscated", "uses_https", "percent_encoded_count",
                          "has_double_encoding", "has_credentials", "path_depth", "query_param_count",
                          "has_embedded_url"],
}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("features_csv")
    p.add_argument("--algorithm", choices=list(ALGORITHMS), default="xgboost")
    p.add_argument("--groups", default=",".join(["none", *GROUPS]))
    p.add_argument("--extra-group", action="append", default=[], help="NAME=feature1,feature2")
    p.add_argument("--test-size", type=float, default=0.2)
    p.add_argument("--val-size", type=float, default=0.2)
    p.add_argument("--n-estimators", type=int, default=None)
    p.add_argument("--max-depth", type=int, default=None)
    p.add_argument("--per-domain-cap", type=int, default=None)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out")
    args = p.parse_args(argv)

    groups = dict(GROUPS)
    for spec in args.extra_group:
        name, _, feats = spec.partition("=")
        groups[name] = [f.strip() for f in feats.split(",") if f.strip()]
    for name, feats in groups.items():
        unknown = [f for f in feats if f not in FEATURE_NAMES]
        if unknown:
            print(f"group {name}: unknown features {unknown}", file=sys.stderr)
            return 2
    wanted = [g.strip() for g in args.groups.split(",") if g.strip()]
    for g in wanted:
        if g != "none" and g not in groups:
            print(f"unknown group {g}", file=sys.stderr)
            return 2

    df = load_features(args.features_csv, per_domain_cap=args.per_domain_cap, seed=args.seed)
    X_full = df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64)
    y = df["label"].to_numpy(dtype=int)
    groups_col = df["registrable_domain"].fillna("").astype(str).to_numpy() if "registrable_domain" in df.columns else None
    sources = df["source"].to_numpy()
    shapes = np.array([url_shape(v) for v in X_full])
    tr, va, _te, split = split_by_site(X_full, y, groups_col, test_size=args.test_size, val_size=args.val_size,
                                       seed=args.seed)
    report = {"algorithm": args.algorithm, "split": split, "train_rows": int(len(tr)), "validation_rows": int(len(va)),
              "note": "validation only; the test part was not used", "results": {}}
    for g in wanted:
        feats = [] if g == "none" else groups[g]
        X = X_full.copy()
        for f in feats:
            X[:, FEATURE_NAMES.index(f)] = 0.0
        model = build_model(args.algorithm, args.seed, n_estimators=args.n_estimators, max_depth=args.max_depth,
                            y_train=y[tr]).fit(X[tr], y[tr])
        p_val = model.predict_proba(X[va])[:, 1]
        th = select_thresholds(y[va], p_val, suspicious_fpr=0.05, high_fpr=0.01, decision=None)
        ev = evaluate_part(y[va], p_val, sources[va], shapes[va], th)
        report["results"][g] = {"disabled": feats, "decision_threshold": th["decision_threshold"],
                                "recommended_thresholds": th["recommended_thresholds"], "validation": ev}
        d = ev["decision"]["all"]
        print(f"{g:20s} recall {d['recall']:.4f}  FPR {d['false_positive_rate']:.4f}  F1 {d['f1']:.4f}", file=sys.stderr)
    text = json.dumps(report, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
