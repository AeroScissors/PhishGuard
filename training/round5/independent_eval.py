"""Independent evaluation of the locked model and the baselines on sets never used
for training, tuning or thresholds (domain-disjoint from the whole pool).
Server load path: artifacts.validate_artifact + load_model. Batch scoring through the
loaded engine's own estimator is checked against the per-URL engine call."""
import sys, json, time, resource, numpy as np, pandas as pd
from pathlib import Path
sys.path.insert(0, "/home/trainer/phishguard/ml_training_kit/scripts")
from common5 import *
from phishguard_detection import extract_features
from phishguard_detection.heuristics import evaluate_heuristics
from phishguard_detection.providers.artifacts import read_manifest, load_model, validate_artifact
import xgboost as xgb
rows, X = load()
sel = json.load(open("/home/trainer/work/selection.json"))
ind = np.where(rows.role.values == "independent")[0]; diag = np.where(rows.role.values == "diagnostic")[0]
te = np.load(B + "split.npz")["test"]
rng = np.random.default_rng(11)

def server_engine(d):
    d = Path(d); m = read_manifest(d); rep = validate_artifact(d, m); assert rep.ok, rep.messages
    return m, load_model(d, m)

models = {}
m, e = server_engine("/home/trainer/work/export/xgb-multisource-v1")
bst = xgb.Booster(); bst.load_model("/home/trainer/work/export/xgb-multisource-v1/model.json")
def xgb_batch(Xs): return bst.predict(xgb.DMatrix(Xs, feature_names=m.feature_names))
models["xgb-multisource-v1 (selected)"] = (e, xgb_batch, m.recommended_thresholds["suspicious"], m.recommended_thresholds["high"])
for name, d in [("lr-baseline-v1", "/home/trainer/phishguard/models/lr-baseline-v1"), ("lr-multisource-v2", "/tmp/v2zip/lr-multisource-v2")]:
    mm, ee = server_engine(d)
    est = ee.model; n = len(ee.feature_names); pi = ee._phish_index
    models[name] = (ee, (lambda est, n, pi: lambda Xs: est.predict_proba(Xs[:, :n])[:, pi])(est, n, pi), 0.5, 0.8)

# parity: batch path == per-URL server engine
parity = {}
chk = rng.choice(np.concatenate([ind, te]), 1500, replace=False)
for name, (eng, batch, _, _) in models.items():
    a = batch(X[chk]); b = np.array([eng.predict_proba(X[i].tolist()) for i in chk])
    parity[name] = float(np.max(np.abs(a - b))); assert parity[name] < 1e-6, (name, parity[name])
# parity: stored matrix == features recomputed from the served form
fchk = rng.choice(ind, 1500, replace=False)
fdiff = max(float(np.max(np.abs(np.array(extract_features(rows.served_url.values[i]).vector) - X[i]))) for i in fchk)
assert fdiff == 0.0, fdiff

def heur_scores(idx):
    return np.array([evaluate_heuristics(extract_features(u)).score for u in rows.served_url.values[idx]]) / 100.0

parts = {"test (pool, domain-disjoint)": te, "independent (all)": ind, "diagnostic curated_hard": diag}
scores = {}
for pname, idx in parts.items():
    sc = {name: batch(X[idx]) for name, (_, batch, _, _) in models.items()}
    sc["rules (heuristics)"] = heur_scores(idx)
    scores[pname] = sc
TH = {name: (s, h) for name, (_, _, s, h) in models.items()}; TH["rules (heuristics)"] = (0.30, 0.60)

def block(idx, sc):
    y = rows.label.values[idx]; src = rows.source.values[idx]; sh = rows["shape"].values[idx]
    out = {}
    for name, p in sc.items():
        s, h = TH[name]
        r = {"overall_at_suspicious": metrics(y, p, s), "overall_at_high": metrics(y, p, h)}
        if (y == 0).any() and (y == 1).any(): r["ranking"] = ranking(y, p)
        for lvl, t in (("suspicious", s), ("high", h)):
            r[f"legit_deep_fpr_{lvl}"] = float((p[(y == 0) & (sh == "deep")] >= t).mean()) if ((y == 0) & (sh == "deep")).any() else None
            r[f"legit_home_fpr_{lvl}"] = float((p[(y == 0) & (sh == "home")] >= t).mean()) if ((y == 0) & (sh == "home")).any() else None
            r[f"phish_deep_recall_{lvl}"] = float((p[(y == 1) & (sh == "deep")] >= t).mean()) if ((y == 1) & (sh == "deep")).any() else None
            r[f"phish_home_recall_{lvl}"] = float((p[(y == 1) & (sh == "home")] >= t).mean()) if ((y == 1) & (sh == "home")).any() else None
        r["by_source"] = {}
        for sname, lab in sorted(set(zip(src.tolist(), y.tolist()))):
            mk = (src == sname) & (y == lab)
            r["by_source"][f"{sname} ({'phishing' if lab else 'legitimate'})"] = {"rows": int(mk.sum()), "label": int(lab),
                "deep_rows": int((mk & (sh == "deep")).sum()), "flag_rate_suspicious_deep": float((p[mk & (sh == "deep")] >= s).mean()) if (mk & (sh == "deep")).any() else None,
                "home_rows": int((mk & (sh == "home")).sum()), "flag_rate_suspicious_home": float((p[mk & (sh == "home")] >= s).mean()) if (mk & (sh == "home")).any() else None,
                "flag_rate_suspicious": float((p[mk] >= s).mean()), "flag_rate_high": float((p[mk] >= h).mean())}
        out[name] = r
    return out

report = {"selection_sha256_of_file": None, "thresholds": {k: {"suspicious": v[0], "high": v[1]} for k, v in TH.items()},
          "parity_max_abs_batch_vs_server_engine": parity, "feature_parity_max_abs_on_1500_independent": fdiff,
          "parts": {p: block(idx, scores[p]) for p, idx in parts.items()}}
# complementarity on independent: union of model (suspicious) and rules (suspicious)
y = rows.label.values[ind]; pm = scores["independent (all)"]["xgb-multisource-v1 (selected)"]; pr = scores["independent (all)"]["rules (heuristics)"]
u = (pm >= TH["xgb-multisource-v1 (selected)"][0]) | (pr >= 0.30)
report["independent_model_or_rules"] = {"recall": float(u[y == 1].mean()), "fpr": float(u[y == 0].mean())}
# latency / memory / size of the selected model through the server engine
e = models["xgb-multisource-v1 (selected)"][0]
lat = []; expl = []
for i in rng.choice(ind, 500, replace=False):
    t = time.perf_counter(); fs = extract_features(rows.served_url.values[i]); e.predict_proba(fs.vector); lat.append((time.perf_counter() - t) * 1000)
    t = time.perf_counter(); e.contributions(fs.vector); expl.append((time.perf_counter() - t) * 1000)
report["selected_cost"] = {"features_plus_score_ms_p50": float(np.percentile(lat, 50)), "features_plus_score_ms_p95": float(np.percentile(lat, 95)),
    "explanation_ms_p50": float(np.percentile(expl, 50)), "explanation_ms_p95": float(np.percentile(expl, 95)),
    "artifact_bytes": Path("/home/trainer/work/export/xgb-multisource-v1/model.json").stat().st_size,
    "process_max_rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024}
json.dump(report, open(sys.argv[1], "w"), indent=1)
# compact table
for p in parts:
    print("==", p)
    for name, r in report["parts"][p].items():
        a = r["overall_at_suspicious"]; b = r["overall_at_high"]
        print(f"  {name:32s} sus: rec={a['recall'] if a['recall'] is None else round(a['recall'],4)} fpr={a['fpr'] if a['fpr'] is None else round(a['fpr'],4)} deepFPR={r['legit_deep_fpr_suspicious']} homeFPR={r['legit_home_fpr_suspicious']} | high: rec={b['recall'] if b['recall'] is None else round(b['recall'],4)} fpr={b['fpr'] if b['fpr'] is None else round(b['fpr'],4)} | prauc={r.get('ranking',{}).get('pr_auc')}")
print(report["independent_model_or_rules"], report["selected_cost"], parity)
