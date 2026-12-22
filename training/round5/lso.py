"""Leave-source-out check (validation-side only): train without one source, set the
1%-FPR threshold on the other sources' validation rows, then score the held-out source."""
import sys, json, numpy as np, xgboost as xgb
from common5 import *
rows, X = load(); names = list(FEATURE_NAMES)
from extra_features import NAMES as XN
XE = np.hstack([X, np.load(B + "X_extra.npy")]); allnames = names + list(XN)
s = np.load(B + "split.npz"); tr, va = s["train"], s["val"]
src = rows.source.values; y = rows.label.values
sets = {"base35": names, "extra": allnames,
        "extra_no_www": [n for n in allnames if n != "has_www"],
        "extra_no_www_country": [n for n in allnames if n not in ("has_www", "tld_is_country")]}
out = {}
for S in ["phiusiil", "ealvaradob", "phdb_inactive"]:
    trS, vaO, vaS = tr[src[tr] != S], va[src[va] != S], va[src[va] == S]
    for k, fs in sets.items():
        cols = [allnames.index(n) for n in fs]
        m = xgb.XGBClassifier(n_estimators=600, max_depth=6, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8, tree_method="hist", n_jobs=4, random_state=0)
        m.fit(XE[trS][:, cols], y[trS], sample_weight=weights(rows, trS))
        pO = m.predict_proba(XE[vaO][:, cols])[:, 1]; t = thr_at_fpr(y[vaO], pO, 0.01, legit_weights(rows, vaO))
        pS = m.predict_proba(XE[vaS][:, cols])[:, 1]; yS = y[vaS]
        r = {"threshold": t, "recall_other": metrics(y[vaO], pO, t)["recall"]}
        if (yS == 1).any(): r["heldout_phish_recall"] = float((pS[yS == 1] >= t).mean())
        if (yS == 0).any(): r["heldout_legit_fpr"] = float((pS[yS == 0] >= t).mean())
        out[f"{S}|{k}"] = r; print(S, k, json.dumps({a: round(b, 4) for a, b in r.items()}), flush=True)
json.dump(out, open("/home/trainer/work/runs/lso.json", "w"), indent=1)
