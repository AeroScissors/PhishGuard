"""Round 10 fit: the second stage and its warning threshold, from training and validation sites only. Writes frozen10.json."""
import json
import sys

import numpy as np
import pandas as pd
from common10 import BANDS, FROZEN, OUT, SMOKE, V1, V1_MANIFEST, design, final_scores, sha256, warns
from scipy.optimize import minimize

FP_MARGIN = 0.75  # the validation false-warning rate must stay at or below 75% of v1's (README, amendment)


def fit(base, age, y):
    """Logistic regression with an L2 penalty (as scikit-learn's C=1) and weights of at least 0."""
    X = design(base, age)

    def loss(w):
        z = w[0] + X @ w[1:]
        r = 1 / (1 + np.exp(-z)) - y
        return np.sum(np.logaddexp(0, z) - y * z) + 0.5 * w[1:] @ w[1:], np.concatenate([[r.sum()], X.T @ r + w[1:]])
    res = minimize(loss, np.zeros(X.shape[1] + 1), jac=True, method="L-BFGS-B", bounds=[(None, None)] + [(0, None)] * X.shape[1])
    assert res.success, res.message
    return {"intercept": float(res.x[0]), "weights": [float(w) for w in res.x[1:]]}


def rates(y, w):
    tp, fp, fn = int((w & (y == 1)).sum()), int((w & (y == 0)).sum()), int((~w & (y == 1)).sum())
    return {"f1": 2 * tp / (2 * tp + fp + fn), "recall": tp / (tp + fn), "false_warning_rate": fp / int((y == 0).sum()), "tp": tp, "fp": fp, "fn": fn}


def choose_threshold(frozen, base, age, y, v1_warned):
    cap = FP_MARGIN * int((v1_warned & (y == 0)).sum())
    best = None
    for t in np.unique(np.round(final_scores(frozen, base, age)[~np.isnan(age)], 6)):
        r = rates(y, warns({**frozen, "warning_threshold": t}, base, age))
        if r["fp"] <= cap and (best is None or r["f1"] >= best[1]["f1"]):
            best = (float(t), r)
    if best is None:
        sys.exit("ERROR: no threshold keeps validation false warnings under the cap.")
    return best


if __name__ == "__main__":
    if FROZEN.exists() and not SMOKE:
        sys.exit(f"ERROR: {FROZEN} exists; the model is frozen once.")
    df = pd.read_parquet(OUT / "trainval.parquet")
    tr, va = df[(df.part == "train") & df.age.notna()], df[df.part == "validation"]
    frozen = {"smoke": SMOKE, "base": V1.name, "base_sha256": sha256(V1 / V1_MANIFEST["artifact_file"]), "bands_days": BANDS, **fit(tr.v1.values, tr.age.values, tr.label.values)}
    base, age, y, none = va.v1.values, va.age.values, va.label.values, np.full(len(va), np.nan)
    v1w = warns({**frozen, "warning_threshold": 2}, base, none)
    frozen["warning_threshold"], r = choose_threshold(frozen, base, age, y, v1w)
    frozen |= {"trainval_sha256": sha256(OUT / "trainval.parquet"), "train_rows_with_age": len(tr), "validation": {"with_age": r, "v1": rates(y, v1w), "rows": len(va), "phishing": int(y.sum())}}
    FROZEN.write_text(json.dumps(frozen, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(frozen, indent=1), f"\nfrozen file SHA-256: {sha256(FROZEN)}")
