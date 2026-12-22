import json, math, numpy as np, pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score
from phishguard_detection import FEATURE_NAMES
B = "/home/trainer/data/build/"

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

def weights(rows, idx):
    """Each class gets half the total weight; inside a class each URL shape
    (home / deep) gets an equal share, so shape alone carries no label prior."""
    lab = rows.label.values[idx]; sh = rows["shape"].values[idx]
    w = np.zeros(len(idx))
    for l in (0, 1):
        for s in ("home", "deep"):
            m = (lab == l) & (sh == s)
            if m.sum(): w[m] = 0.25 / m.sum()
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
