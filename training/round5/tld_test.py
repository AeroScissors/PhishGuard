"""Experiment: TLD phishing log-odds table fit on the TRAIN split only (smoothed), as a feature."""
import numpy as np, json, xgboost as xgb
from common5 import *
from extra_features import NAMES as XN
from extra2 import NAMES2
rows, X = load(); s = np.load(B + "split.npz"); tr, va = s["train"], s["val"]
XE = np.hstack([X, np.load(B + "X_extra.npy"), np.load(B + "X_extra2.npy")])
tld = rows.hostname.str.rsplit(".", n=1).str[-1].values; y = rows.label.values; w = weights(rows, tr)
import pandas as pd
d = pd.DataFrame({"tld": tld[tr], "y": y[tr], "w": w})
g = d.groupby("tld").apply(lambda x: pd.Series({"pw": (x.w * x.y).sum(), "lw": (x.w * (1 - x.y)).sum(), "n": len(x)}), include_groups=False)
k = 50.0; prior = (d.w * d.y).sum() / d.w.sum()
g["logodds"] = np.log((g.pw + k * prior) / (g.lw + k * (1 - prior)))
g = g[g.n >= 200]
import sys
if "gtld" in sys.argv: g = g[g.index.str.len() > 2]
tab = g.logodds.to_dict()
col = np.array([tab.get(t, 0.0) for t in tld])
XT = np.hstack([XE, col[:, None]])
def run(Xm, label):
    m = xgb.XGBClassifier(n_estimators=2000, max_depth=6, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8, tree_method="hist",
                          eval_metric="aucpr", early_stopping_rounds=100, n_jobs=4, random_state=0)
    m.fit(Xm[tr], y[tr], sample_weight=w, eval_set=[(Xm[va], y[va])], sample_weight_eval_set=[weights(rows, va)], verbose=False)
    p = m.predict_proba(Xm[va])[:, 1]; lw = legit_weights(rows, va); t = thr_at_fpr(y[va], p, 0.01, lw)
    print(label, round(metrics(y[va], p, t, lw)["recall"], 4), len(tab), flush=True)
run(XT, "extra2+tld_logodds")
print(sorted(tab.items(), key=lambda kv: -kv[1])[:25]); print(sorted(tab.items(), key=lambda kv: kv[1])[:25])
