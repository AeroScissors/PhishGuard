"""Hostname entropy investigation (pool, train+val only)."""
import json, pickle, numpy as np, pandas as pd
from common5 import *
rows, X = load(); F = list(FEATURE_NAMES); s = np.load(B + "split.npz"); tr, va = s["train"], s["val"]
df = pd.DataFrame(X, columns=F); df["label"] = rows.label.values; df["source"] = rows.source.values; df["shape"] = rows["shape"].values
d = df.iloc[np.concatenate([tr, va])]
out = {"corr_entropy_vs_hostname_length": float(np.corrcoef(d.hostname_entropy, d.hostname_length)[0, 1]),
       "corr_entropy_vs_url_entropy": float(np.corrcoef(d.hostname_entropy, d.url_entropy)[0, 1])}
d = d.assign(len_bucket=pd.cut(d.hostname_length, [0, 10, 14, 18, 22, 28, 40, 300]))
out["entropy_mean_by_length_bucket"] = d.groupby(["len_bucket", "label"], observed=True).hostname_entropy.agg(["mean", "count"]).round(3).reset_index().astype(str).to_dict("records")
# max possible entropy is log2(len); normalised entropy separates "random looking" from "long"
d = d.assign(norm_entropy=d.hostname_entropy / np.log2(d.hostname_length.clip(lower=2)))
out["normalised_entropy_mean_by_length_bucket"] = d.groupby(["len_bucket", "label"], observed=True).norm_entropy.mean().round(3).reset_index().astype(str).to_dict("records")
# what the 35-feature XGBoost does with entropy: partial dependence on validation sample
m = pickle.load(open("/home/trainer/work/runs/xgb_d6_lr01/scratch_model.pkl", "rb"))["model"]
j = F.index("hostname_entropy"); Xv = X[va][np.random.default_rng(0).choice(len(va), 20000, replace=False)]
pd_ = []
for v in np.arange(2.0, 4.6, 0.2):
    Xp = Xv.copy(); Xp[:, j] = v; pd_.append((round(float(v), 1), round(float(m.predict_proba(Xp)[:, 1].mean()), 4)))
out["xgb35_partial_dependence_hostname_entropy"] = pd_
# legit false warnings at the 1%-FPR threshold vs all legit (validation)
p = np.load("/home/trainer/work/runs/xgb_d6_lr01/val_proba.npy"); y = rows.label.values[va]
t = json.load(open("/home/trainer/work/runs/xgb_d6_lr01/val.json"))["val_at_fpr_0.01"]["threshold"]
v = df.iloc[va]; fp = (p >= t) & (y == 0)
out["legit_fp_vs_all_legit"] = {c: {"fp_mean": round(float(v[c][fp].mean()), 3), "legit_mean": round(float(v[c][y == 0].mean()), 3)} for c in ["hostname_entropy", "hostname_length", "subdomain_count", "uses_https", "tld_is_high_abuse", "special_char_count", "suspicious_keyword_count"]}
out["legit_fp_by_source"] = pd.Series(rows.source.values[va][fp]).value_counts().to_dict()
out["legit_fp_examples"] = rows.url.values[va][fp][:40].tolist()
json.dump(out, open("/home/trainer/work/runs/entropy.json", "w"), indent=1)
print(json.dumps({k: out[k] for k in out if k != "legit_fp_examples"}, indent=0)[:6000]); print(out["legit_fp_examples"][:40])
