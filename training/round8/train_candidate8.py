"""Fit one round 8 XGBoost candidate on the train split and score validation only.
Inputs: the 63 features with tld_risk_score zeroed, plus the character CNN's score (out-of-fold on training rows)
unless the run is the control (`"char": false`).

usage: python train_candidate8.py NAME '{"max_depth":12,"learning_rate":0.05,"n_estimators":3000,"tld_balanced":false,"char":true}'
"""
import json
import os
import sys
import time
from pathlib import Path

import numpy as np
import xgboost as xgb
from common8 import B, FEATURE_NAMES, NAMES64, W, legit_weights, load, ranking, weights, with_char_score

name, params = sys.argv[1], json.loads(sys.argv[2])
use_char, by_tld = params.pop("char"), params.pop("tld_balanced")
rows, X = load()
s = np.load(B + "split.npz")
tr, va = s["train"], s["val"]
X = with_char_score(X, np.load(W + "char_scores.npy"))
names = list(NAMES64 if use_char else FEATURE_NAMES)
X = X[:, : len(names)]
ytr, yva = rows.label.values[tr], rows.label.values[va]
t0 = time.time()
model = xgb.XGBClassifier(n_estimators=params["n_estimators"], max_depth=params["max_depth"], learning_rate=params["learning_rate"],
                          subsample=0.8, colsample_bytree=0.8, min_child_weight=4, reg_lambda=3.0, tree_method="hist",
                          objective="binary:logistic", eval_metric="aucpr", device=os.environ.get("XGB_DEVICE", "cpu"),
                          early_stopping_rounds=100, n_jobs=4, random_state=0)
# early stopping watches the validation split (selection data, never test)
model.fit(X[tr], ytr, sample_weight=weights(rows, tr, by_tld=by_tld), eval_set=[(X[va], yva)], sample_weight_eval_set=[weights(rows, va)], verbose=False)
fit_s = time.time() - t0
best = int(model.best_iteration)
booster = model.get_booster()[: best + 1]  # the trees that predict_proba uses; this is also what gets exported
booster.set_param({"device": "cpu"})  # validation scores come from the CPU path the server runs
booster.feature_names = names
p = booster.predict(xgb.DMatrix(X[va], feature_names=names))
out = Path(W) / "runs" / name
out.mkdir(parents=True, exist_ok=True)
booster.save_model(str(out / "booster.json"))
np.save(out / "val_proba.npy", p)
res = {"name": name, "params": params, "char": use_char, "tld_balanced": by_tld, "best_iteration": best, "fit_seconds": round(fit_s, 1),
       "val_rows": int(len(va)), "val_ranking": ranking(yva, p, legit_weights(rows, va))}
(out / "val.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
print(f"{name:24s} chars={use_char} val_pr_auc={res['val_ranking']['pr_auc']:.4f} rounds={best + 1} fit={fit_s:.0f}s", flush=True)
