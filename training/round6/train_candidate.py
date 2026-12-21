"""Fit one candidate on the train split and score it on validation only."""
import sys, json, time, os, pickle, numpy as np
from common5 import *
name, algo = sys.argv[1], sys.argv[2]
params = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
drop = params.pop("drop_features", [])
extra = params.pop("extra", False)
zero = params.pop("zero_features", [])
tld_balanced = params.pop("tld_balanced", False)
rows, X = load()
# round 6: a zeroed feature is constant in training, so the model never splits on it and ignores its served value
for f_ in zero:
    X[:, FEATURE_NAMES.index(f_)] = 0.0
if extra:
    from extra_features import NAMES as XN
    X = np.hstack([X, np.load(B + "X_extra.npy")]); FEATURE_NAMES = tuple(FEATURE_NAMES) + tuple(XN)
    if extra == 2:
        from extra2 import NAMES2
        X = np.hstack([X, np.load(B + "X_extra2.npy")]); FEATURE_NAMES = FEATURE_NAMES + tuple(NAMES2)
s = np.load(B + "split.npz"); tr, va = s["train"], s["val"]
keep = [i for i, f in enumerate(FEATURE_NAMES) if f not in drop]
Xtr, Xva = X[tr][:, keep], X[va][:, keep]
ytr, yva = rows.label.values[tr], rows.label.values[va]
w = weights(rows, tr, by_tld=tld_balanced)
t0 = time.time()
if algo == "logistic_regression":
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler
    sc = StandardScaler().fit(Xtr)
    m = LogisticRegression(C=params.get("C", 1.0), max_iter=5000).fit(sc.transform(Xtr), ytr, sample_weight=w)
    # fold the scaler into raw-feature coefficients (server explains coef x raw value)
    lr = LogisticRegression(C=params.get("C", 1.0)); lr.classes_ = m.classes_
    lr.coef_ = m.coef_ / sc.scale_; lr.intercept_ = m.intercept_ - (m.coef_ * sc.mean_ / sc.scale_).sum(axis=1)
    lr.n_features_in_ = Xtr.shape[1]; lr.n_iter_ = m.n_iter_
    assert np.allclose(lr.predict_proba(Xva)[:, 1], m.predict_proba(sc.transform(Xva))[:, 1], atol=1e-9)
    model = lr
elif algo in ("random_forest", "extra_trees"):
    from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
    cls = RandomForestClassifier if algo == "random_forest" else ExtraTreesClassifier
    model = cls(n_estimators=params.get("n_estimators", 200), max_leaf_nodes=params.get("max_leaf_nodes", 4096),
                min_samples_leaf=params.get("min_samples_leaf", 2), max_features=params.get("max_features", "sqrt"),
                n_jobs=4, random_state=0).fit(Xtr, ytr, sample_weight=w)
elif algo == "gradient_boosting":
    from sklearn.ensemble import GradientBoostingClassifier
    model = GradientBoostingClassifier(n_estimators=params.get("n_estimators", 300), max_depth=params.get("max_depth", 4),
                                       learning_rate=params.get("learning_rate", 0.1), subsample=0.8,
                                       n_iter_no_change=params.get("n_iter_no_change"), random_state=0).fit(Xtr, ytr, sample_weight=w)
elif algo == "hist_gradient_boosting":
    from sklearn.ensemble import HistGradientBoostingClassifier
    model = HistGradientBoostingClassifier(max_iter=params.get("max_iter", 600), max_leaf_nodes=params.get("max_leaf_nodes", 63),
                                           learning_rate=params.get("learning_rate", 0.1), l2_regularization=1.0,
                                           early_stopping=True, validation_fraction=0.1, random_state=0).fit(Xtr, ytr, sample_weight=w)
elif algo == "xgboost":
    import xgboost as xgb
    model = xgb.XGBClassifier(n_estimators=params.get("n_estimators", 2000), max_depth=params.get("max_depth", 6),
                              learning_rate=params.get("learning_rate", 0.05), subsample=0.8, colsample_bytree=0.8,
                              min_child_weight=params.get("min_child_weight", 1), reg_lambda=params.get("reg_lambda", 1.0),
                              tree_method="hist", objective="binary:logistic", eval_metric="aucpr", device=os.environ.get("XGB_DEVICE", "cpu"),
                              early_stopping_rounds=100, n_jobs=4, random_state=0)
    # early stopping watches the validation split (selection data, never test)
    model.fit(Xtr, ytr, sample_weight=w, eval_set=[(Xva, yva)], sample_weight_eval_set=[weights(rows, va)], verbose=False)
elif algo == "lightgbm":
    import lightgbm as lgb
    model = lgb.LGBMClassifier(n_estimators=params.get("n_estimators", 3000), num_leaves=params.get("num_leaves", 63),
                               learning_rate=params.get("learning_rate", 0.05), subsample=0.8, subsample_freq=1,
                               colsample_bytree=0.8, n_jobs=4, random_state=0, verbose=-1)
    model.fit(Xtr, ytr, sample_weight=w, eval_set=[(Xva, yva)], eval_sample_weight=[weights(rows, va)],
              callbacks=[lgb.early_stopping(100, verbose=False)])
fit_s = time.time() - t0
p = model.predict_proba(Xva)[:, 1]
lw = legit_weights(rows, va)
res = {"name": name, "algo": algo, "params": params, "extra": extra, "drop_features": drop, "zero_features": zero, "tld_balanced": tld_balanced, "fit_seconds": round(fit_s, 1),
       "val_rows": int(len(va)), "val": {**ranking(yva, p, lw)}}
for target in (0.01, 0.005):
    t = thr_at_fpr(yva, p, target, lw)
    mt = metrics(yva, p, t, lw)
    src = rows.source.values[va]; sh = rows["shape"].values[va]
    mt["legit_deep_fpr"] = float(((p >= t) & (yva == 0) & (sh == "deep")).sum() / ((yva == 0) & (sh == "deep")).sum())
    mt["legit_home_fpr"] = float(((p >= t) & (yva == 0) & (sh == "home")).sum() / ((yva == 0) & (sh == "home")).sum())
    mt["by_source"] = {s_: {"rows": int((src == s_).sum()), "warn_rate": float((p[src == s_] >= t).mean())} for s_ in sorted(set(src))}
    res[f"val_at_fpr_{target}"] = mt
res["val_at_0.5"] = metrics(yva, p, 0.5, lw)
if hasattr(model, "best_iteration") and getattr(model, "best_iteration", None) is not None:
    res["best_iteration"] = int(model.best_iteration)
if algo == "lightgbm": res["best_iteration"] = int(model.best_iteration_)
if algo == "hist_gradient_boosting": res["n_iter"] = int(model.n_iter_)
os.makedirs(f"{W}runs/{name}", exist_ok=True)
# local scratch copy of a model this script just trained (never shipped, never loaded from elsewhere)
pickle.dump({"model": model, "keep": keep}, open(f"{W}runs/{name}/scratch_model.pkl", "wb"))
np.save(f"{W}runs/{name}/val_proba.npy", p)
res["peak_rss_mb"] = None  # resource is Unix-only
result_path = Path(W) / "runs" / name / "val.json"
pending = result_path.with_suffix(".tmp")
pending.write_text(json.dumps(res, indent=1), encoding="utf-8")
pending.replace(result_path)
m1 = res["val_at_fpr_0.01"]
print(f"{name:28s} prauc={res['val'].get('pr_auc',0):.4f} rec@1%={m1['recall']:.4f} deepFPR={m1['legit_deep_fpr']:.4f} homeFPR={m1['legit_home_fpr']:.4f} rec@0.5%={res['val_at_fpr_0.005']['recall']:.4f} fit={fit_s:.0f}s", flush=True)
