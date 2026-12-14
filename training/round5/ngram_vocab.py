"""Diagnostic: vocabulary-based char n-gram LR, to inspect which n-grams carry weight (shortcut check)."""
import numpy as np, json, sys
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from common5 import *
rows, X = load(); s = np.load(B + "split.npz"); tr, va = s["train"], s["val"]
u = rows.url.values; y = rows.label.values
vec = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=20, max_features=300000, sublinear_tf=True, dtype=np.float32)
Xtr = vec.fit_transform(u[tr]); Xva = vec.transform(u[va])
m = LogisticRegression(C=4.0, max_iter=300).fit(Xtr, y[tr], sample_weight=weights(rows, tr))
p = m.predict_proba(Xva)[:, 1]; lw = legit_weights(rows, va)
t = thr_at_fpr(y[va], p, 0.01, lw); print("vocab", len(vec.vocabulary_), metrics(y[va], p, t, lw)["recall"])
names = np.array(vec.get_feature_names_out()); c = m.coef_[0]; o = np.argsort(c)
print("LEGIT", [repr(n) for n in names[o[:60]]])
print("PHISH", [repr(n) for n in names[o[-80:]][::-1]])
