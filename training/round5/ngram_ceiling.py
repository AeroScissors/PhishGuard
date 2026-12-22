"""Diagnostic only: how much signal is in the raw URL text beyond the 35 features?
Char 3-5 gram hashing + logistic regression on the same domain-grouped split."""
import numpy as np, json
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression
from common5 import *
rows, X = load(); s = np.load(B + "split.npz"); tr, va = s["train"], s["val"]
hv = HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2**21, alternate_sign=False, norm="l2", lowercase=True)
u = rows.url.values
Xtr, Xva = hv.transform(u[tr]), hv.transform(u[va])
y = rows.label.values
m = LogisticRegression(C=4.0, max_iter=300, solver="saga" if False else "lbfgs").fit(Xtr, y[tr], sample_weight=weights(rows, tr))
p = m.predict_proba(Xva)[:, 1]; lw = legit_weights(rows, va)
out = {"val": ranking(y[va], p, lw)}
for t_ in (0.01, 0.005):
    t = thr_at_fpr(y[va], p, t_, lw); out[str(t_)] = metrics(y[va], p, t, lw)
np.save("/home/trainer/work/runs/ngram_val_proba.npy", p)
print(json.dumps(out, indent=1))
