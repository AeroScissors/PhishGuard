import json, math, os, numpy as np, pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score
from phishguard_detection import FEATURE_NAMES
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2].as_posix()  # the repository, wherever it is checked out
ROUND = os.environ.get("PG_ROUND", "round6")  # round 7 reuses these scripts on data/round7
B = f"{ROOT}/data/{ROUND}/build/"
W = f"{ROOT}/data/{ROUND}/work/"
TLD_SCALE_CAP = 20.0  # most a TLD-balanced weight may grow, so a handful of rare-class rows cannot dominate

def load():
    rows = pd.read_parquet(B + "rows.parquet"); X = np.load(B + "X.npy")
    return rows, X

def make_split(rows, seed=42):
    from sklearn.model_selection import GroupShuffleSplit
    pool = np.where(rows.role.values == "pool")[0]
    g = rows.registrable_domain.values[pool]
    y = rows.label.values[pool]
    rest, test = next(GroupShuffleSplit(1, test_size=0.2, random_state=seed).split(pool, y, g))
    tr, va = next(GroupShuffleSplit(1, test_size=0.25, random_state=seed + 1).split(rest, y[rest], g[rest]))
    return pool[rest[tr]], pool[rest[va]], pool[test]

def weights(rows, idx, by_tld=False):
    """Each class gets half the total weight; inside a class each URL shape
    (home / deep) gets an equal share, so shape alone carries no label prior.
    by_tld (round 7): then, inside each top-level domain that has both classes,
    phishing and legitimate URLs get equal weight, so the ending alone carries
    no label prior either (each scale factor capped at TLD_SCALE_CAP)."""
    lab = rows.label.values[idx]; sh = rows["shape"].values[idx]
    w = np.zeros(len(idx))
    for l in (0, 1):
        for s in ("home", "deep"):
            m = (lab == l) & (sh == s)
            if m.sum(): w[m] = 0.25 / m.sum()
    if by_tld:
        tld = np.array([t if not t.isdigit() else "<ip>" for t in (h.rsplit(".", 1)[-1] for h in rows.hostname.values[idx])])
        for t in np.unique(tld):
            legit, phish = (tld == t) & (lab == 0), (tld == t) & (lab == 1)
            wl, wp = w[legit].sum(), w[phish].sum()
            if wl > 0 and wp > 0:
                half = (wl + wp) / 2
                w[legit] *= min(half / wl, TLD_SCALE_CAP)
                w[phish] *= min(half / wp, TLD_SCALE_CAP)
    return w * len(idx)

def legit_weights(rows, idx):
    """For FPR on validation: equal weight to legitimate home and deep URLs."""
    sh = rows["shape"].values[idx]; lab = rows.label.values[idx]
    w = np.ones(len(idx))
    for s in ("home", "deep"):
        m = (lab == 0) & (sh == s)
        if m.sum(): w[m] = 0.5 * (lab == 0).sum() / m.sum()
    return w

def thr_at_fpr(y, p, target, w=None):
    """Lowest threshold whose weighted FPR on legitimate rows is <= target."""
    w = np.ones(len(y)) if w is None else w
    neg = y == 0
    order = np.argsort(-p[neg]); pn = p[neg][order]; wn = w[neg][order]
    cum = np.cumsum(wn) / wn.sum()
    k = np.searchsorted(cum, target, side="right")  # first k scores may be flagged
    if k >= len(pn): return 1e-6
    cut = pn[k]
    above = p[p > cut]
    t = (cut + above.min()) / 2 if len(above) else math.nextafter(cut, 1.0)
    return float(min(max(t, 1e-6), 1 - 1e-6))

def metrics(y, p, t, w=None):
    w = np.ones(len(y)) if w is None else w
    pred = p >= t
    tp = int(((pred) & (y == 1)).sum()); fp = int(((pred) & (y == 0)).sum())
    fn = int(((~pred) & (y == 1)).sum()); tn = int(((~pred) & (y == 0)).sum())
    fpr_w = float((w * (pred & (y == 0))).sum() / (w * (y == 0)).sum()) if (y == 0).any() else None
    rec = tp / (tp + fn) if tp + fn else None
    prec = tp / (tp + fp) if tp + fp else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else None
    return {"threshold": round(t, 6), "precision": prec, "recall": rec, "f1": f1,
            "fpr": fp / (fp + tn) if fp + tn else None, "fpr_shape_balanced": fpr_w,
            "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn}}

def ranking(y, p, w=None):
    if len(set(y.tolist())) < 2: return {}
    return {"pr_auc": float(average_precision_score(y, p, sample_weight=w)), "roc_auc": float(roc_auc_score(y, p, sample_weight=w))}
