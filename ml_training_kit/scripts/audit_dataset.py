#!/usr/bin/env python3
"""Looks for shortcuts in a featurised dataset before you train on it.

    python scripts/audit_dataset.py features.csv --out audit.json

A model learns whatever separates the labels most easily. In public URL
corpora that is often not phishing at all but how the corpus was collected:
legitimate rows that are all home pages, phishing rows that all have a path,
one class with no scheme, one source with only one label. A model that learns
those shortcuts scores well on a split of the same corpus and badly on real
traffic. This script reports, per source and label:

* rows, sites, and the share of host-only links (no path beyond "/", no query);
* the share of https links;
* for every feature, how well that feature alone separates the labels within
  each source (ROC AUC of the raw value; 0.5 = no separation, 1.0 or 0.0 =
  perfect). A single feature near 1.0 or 0.0 is a warning sign, above all a
  length or shape feature.

It prints warnings for: a source with only one label; a host-only share that
differs by more than 0.5 between labels in a source (URL shape predicts the
label); an https share that differs by more than 0.5; one feature with AUC
above 0.95 or below 0.05 in a source; legitimate deep links coming from a
single source. Nothing here changes the data.
"""

from __future__ import annotations

import argparse
import json
import sys

import _common  # noqa: F401

import numpy as np
import pandas as pd

from _training import url_shape
from phishguard_detection import FEATURE_NAMES


def auc(y: np.ndarray, x: np.ndarray) -> float | None:
    """ROC AUC of a single score, with ties counted as half (Mann-Whitney)."""
    pos, neg = x[y == 1], x[y == 0]
    if len(pos) == 0 or len(neg) == 0:
        return None
    ranks = pd.Series(np.concatenate([pos, neg])).rank(method="average").to_numpy()
    r_pos = ranks[: len(pos)].sum()
    return float((r_pos - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("features_csv")
    p.add_argument("--out")
    p.add_argument("--max-rows-per-source", type=int, default=200_000, help="sample for the per-feature AUC")
    args = p.parse_args(argv)

    df = pd.read_csv(args.features_csv)
    missing = [c for c in ("label", *FEATURE_NAMES) if c not in df.columns]
    if missing:
        print(f"missing columns: {', '.join(missing[:5])}", file=sys.stderr)
        return 2
    if "source" not in df.columns:
        df["source"] = "all"
    for name in FEATURE_NAMES:
        if df[name].dtype == bool:
            df[name] = df[name].astype(int)
    X = df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64)
    df["shape"] = [url_shape(v) for v in X]

    report: dict = {"rows": int(len(df)), "sources": {}, "warnings": []}
    for source, part in df.groupby("source"):
        entry: dict = {"by_label": {}}
        for label, lp in part.groupby("label"):
            entry["by_label"][str(int(label))] = {
                "rows": int(len(lp)),
                "sites": int(lp["registrable_domain"].nunique()) if "registrable_domain" in lp else None,
                "host_only_share": round(float((lp["shape"] == "host_only").mean()), 4),
                "https_share": round(float(lp["uses_https"].mean()), 4),
            }
        labels = entry["by_label"]
        if len(labels) < 2:
            report["warnings"].append(f"{source}: only label {next(iter(labels))}; the model can learn the source "
                                      "instead of phishing signs")
        else:
            d_shape = labels["1"]["host_only_share"] - labels["0"]["host_only_share"]
            d_https = labels["1"]["https_share"] - labels["0"]["https_share"]
            if abs(d_shape) > 0.5:
                report["warnings"].append(
                    f"{source}: host-only share is {labels['0']['host_only_share']} for legitimate and "
                    f"{labels['1']['host_only_share']} for phishing; URL shape alone predicts the label")
            if abs(d_https) > 0.5:
                report["warnings"].append(
                    f"{source}: https share is {labels['0']['https_share']} for legitimate and "
                    f"{labels['1']['https_share']} for phishing; check how missing schemes were handled")
            sample = part.sample(n=min(len(part), args.max_rows_per_source), random_state=0)
            y = sample["label"].to_numpy(dtype=int)
            aucs = {}
            for name in FEATURE_NAMES:
                a = auc(y, sample[name].to_numpy(dtype=np.float64))
                if a is not None:
                    aucs[name] = round(a, 4)
                    if a > 0.95 or a < 0.05:
                        report["warnings"].append(f"{source}: {name} alone separates the labels (AUC {a:.3f})")
            entry["single_feature_auc"] = dict(sorted(aucs.items(), key=lambda kv: -abs(kv[1] - 0.5)))
        report["sources"][str(source)] = entry

    legit_deep = df[(df["label"] == 0) & (df["shape"] == "deep")]
    if len(legit_deep):
        by_source = legit_deep["source"].value_counts()
        report["legitimate_deep_links_by_source"] = {str(k): int(v) for k, v in by_source.items()}
        if by_source.iloc[0] / len(legit_deep) > 0.9 and len(report["sources"]) > 1:
            report["warnings"].append(
                f"{by_source.index[0]} supplies {by_source.iloc[0] / len(legit_deep):.0%} of all legitimate deep "
                "links; elsewhere a path means phishing")
    else:
        report["legitimate_deep_links_by_source"] = {}
        report["warnings"].append("no legitimate deep links at all: the model will learn that any path is phishing")

    text = json.dumps(report, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
