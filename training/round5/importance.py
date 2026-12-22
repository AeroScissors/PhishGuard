"""Gain importance + permutation importance (recall at the 1% FPR threshold, validation) for one run."""
import sys, pickle, json, numpy as np
from common5 import *
name = sys.argv[1]; extra = len(sys.argv) > 2
rows, X = load(); names = list(FEATURE_NAMES)
if extra:
    from extra_features import NAMES as XN
    X = np.hstack([X, np.load(B + "X_extra.npy")]); names += list(XN)
s = np.load(B + "split.npz"); va = s["val"]
d = pickle.load(open(f"/home/trainer/work/runs/{name}/scratch_model.pkl", "rb")); m, keep = d["model"], d["keep"]
Xv = X[va][:, keep]; y = rows.label.values[va]; lw = legit_weights(rows, va)
p = m.predict_proba(Xv)[:, 1]; t = thr_at_fpr(y, p, 0.01, lw); base = metrics(y, p, t, lw)["recall"]
rng = np.random.default_rng(0); out = []
sub = rng.choice(len(va), 60000, replace=False)
for j, k in enumerate(keep):
    Xp = Xv[sub].copy(); Xp[:, j] = rng.permutation(Xp[:, j])
    pp = m.predict_proba(Xp)[:, 1]
    out.append((names[k], round(base - metrics(y[sub], pp, t, lw[sub])["recall"], 4), round(metrics(y[sub], pp, t, lw[sub])["fpr_shape_balanced"], 4)))
gain = getattr(m, "feature_importances_", None)
res = {"base_recall": base, "threshold": t, "permutation": sorted(out, key=lambda r: -r[1]),
       "gain": sorted([(names[k], float(g)) for k, g in zip(keep, gain)], key=lambda r: -r[1]) if gain is not None else None}
json.dump(res, open(f"/home/trainer/work/runs/{name}/importance.json", "w"), indent=1)
for r in res["permutation"][:30]: print(r)
