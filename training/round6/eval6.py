"""Round 6 and 7 evaluation: the shipped xgb-multisource-v1, a candidate (round 6: v2, round 7: v3)
and the heuristic rules on the round's test split and the independent sets (never used for
training, tuning or thresholds; no site in common with the pool). Models are loaded
through the server's own path (validate_artifact + load_model) and batch scores are
checked against the per-URL engine. Writes JSON to OUT and prints a table.

Note: the test split is fair to the candidate only (v1 was trained on earlier copies of the same
sources). The independent sets are the comparison; any leftover overlap with v1's
round-5 training sites can only favour v1.

Ends with the release gate fixed before training: the candidate must beat v1 at the matched
1% false-warning rate, warn on fewer Majestic home pages, and warn on under 10% of the
Majestic .net, .co and .info home pages (each ending with at least 20 rows).

usage: python eval6.py CANDIDATE_DIR OUT_JSON
"""
import json
import sys
from pathlib import Path

import numpy as np
import xgboost as xgb

from common5 import ROOT, B, W, load, metrics, ranking
from phishguard_detection import extract_features
from phishguard_detection.heuristics import evaluate_heuristics
from phishguard_detection.providers.artifacts import load_model, read_manifest, validate_artifact

V1 = Path(ROOT + "/models/xgb-multisource-v1")
cand_dir, out_path = Path(sys.argv[1]), sys.argv[2]
CAND = read_manifest(cand_dir).model_id
rows, X = load()
te = np.load(B + "split.npz")["test"]
ind = np.where(rows.role.values == "independent")[0]
rng = np.random.default_rng(11)


def engine(d):
    m = read_manifest(d)
    rep = validate_artifact(d, m)
    assert rep.ok, rep.messages
    bst = xgb.Booster()
    bst.load_model(str(d / m.artifact_file))
    n = len(m.feature_names)
    return m, load_model(d, m), (lambda Xs: bst.predict(xgb.DMatrix(Xs[:, :n], feature_names=list(m.feature_names))))


models = {}
for name, d in (("xgb-multisource-v1", V1), (CAND, cand_dir)):
    m, e, batch = engine(d)
    models[name] = {"engine": e, "batch": batch, "sus": m.recommended_thresholds["suspicious"], "high": m.recommended_thresholds["high"]}

report = {"parity_batch_vs_engine": {}, "thresholds": {}}
chk = rng.choice(np.concatenate([ind, te]), 1500, replace=False)
for name, md in models.items():
    a = md["batch"](X[chk])
    b = np.array([md["engine"].predict_proba(X[i].tolist()) for i in chk])
    report["parity_batch_vs_engine"][name] = float(np.max(np.abs(a - b)))
    assert report["parity_batch_vs_engine"][name] < 1e-6, name
    report["thresholds"][name] = {"suspicious": md["sus"], "high": md["high"]}
# the stored matrix equals features recomputed by the server code (training and serving use the same features)
fchk = rng.choice(ind, 1500, replace=False)
report["feature_parity_max_abs"] = max(float(np.max(np.abs(np.array(extract_features(rows.served_url.values[i]).vector) - X[i]))) for i in fchk)
assert report["feature_parity_max_abs"] == 0.0, report["feature_parity_max_abs"]
report["thresholds"]["rules"] = {"suspicious": 0.30, "high": 0.60}


def scores(idx):
    sc = {name: md["batch"](X[idx]) for name, md in models.items()}
    sc["rules"] = np.array([evaluate_heuristics(extract_features(u)).score for u in rows.served_url.values[idx]]) / 100.0
    return sc


def block(idx, sc):
    y, src, sh = rows.label.values[idx], rows.source.values[idx], rows["shape"].values[idx]
    tld = np.array([h.rsplit(".", 1)[-1] for h in rows.hostname.values[idx]])
    out = {}
    for name, p in sc.items():
        s, h = report["thresholds"][name]["suspicious"], report["thresholds"][name]["high"]
        r = {"at_suspicious": metrics(y, p, s), "at_high": metrics(y, p, h)}
        if (y == 0).any() and (y == 1).any():
            r["ranking"] = ranking(y, p)
            # comparison only, not a deployable threshold: recall where this set's own legitimate FPR is 1%
            # Exclude the first negative score over budget, including every tie.
            p64 = np.asarray(p, dtype=np.float64)
            negative = p64[y == 0]
            cutoff_index = len(negative) - int(0.01 * len(negative)) - 1
            cutoff = np.partition(negative, cutoff_index)[cutoff_index]
            t1 = float(np.nextafter(cutoff, np.inf))
            r["recall_at_own_1pct_fpr"] = {"threshold": t1, "recall": float((p64[y == 1] >= t1).mean()),
                                         "fpr": float((negative >= t1).mean())}
        for lab, shp in ((1, "home"), (1, "deep"), (0, "home"), (0, "deep")):
            mk = (y == lab) & (sh == shp)
            r[f"{'phish' if lab else 'legit'}_{shp}_flag_rate"] = float((p[mk] >= s).mean()) if mk.any() else None
        r["by_source"] = {}
        for sname, lab in sorted(set(zip(src.tolist(), y.tolist()))):
            mk = (src == sname) & (y == lab)
            r["by_source"][f"{sname} ({'phishing' if lab else 'legitimate'})"] = {
                "rows": int(mk.sum()), "flag_rate_suspicious": float((p[mk] >= s).mean()), "flag_rate_high": float((p[mk] >= h).mean())}
        legit = y == 0
        r["legit_flag_rate_by_tld"] = {t: {"rows": int((legit & (tld == t)).sum()), "flag_rate": float((p[legit & (tld == t)] >= s).mean())}
                                       for t in ("com", "net", "org", "info", "biz", "io", "app", "dev", "co") if (legit & (tld == t)).sum() >= 50}
        popular = legit & (src == "majestic_top30k")
        r["majestic_flag_rate_by_tld"] = {}
        for suffix in ("net", "co", "info", "app"):
            matched = popular & (tld == suffix)
            r["majestic_flag_rate_by_tld"][suffix] = {
                "rows": int(matched.sum()), "flag_rate": float((p[matched] >= s).mean()) if matched.any() else None,
            }
        out[name] = r
    return out


with open(W + "selection.json", encoding="utf-8") as selection_file:
    selection = json.load(selection_file)
report["validation_controls"] = selection["controls"]
report["selected_candidate"] = next(run for run in selection["leaderboard"] if run["run"] == selection["selected_run"])
report["parts"] = {}
for pname, idx in (("test", te), ("independent", ind)):
    sc = scores(idx)
    report["parts"][pname] = block(idx, sc)
    if pname == "independent":
        y = rows.label.values[idx]
        for name in models:
            u = (sc[name] >= models[name]["sus"]) | (sc["rules"] >= 0.30)
            report["parts"][pname][name]["or_rules"] = {"recall": float(u[y == 1].mean()), "fpr": float(u[y == 0].mean())}
v1r, cr = report["parts"]["independent"]["xgb-multisource-v1"], report["parts"]["independent"][CAND]
majestic = "majestic_top30k (legitimate)"
gate = {"higher recall at the matched 1% false-warning rate": cr["recall_at_own_1pct_fpr"]["recall"] > v1r["recall_at_own_1pct_fpr"]["recall"],
        "fewer Majestic false warnings": cr["by_source"][majestic]["flag_rate_suspicious"] < v1r["by_source"][majestic]["flag_rate_suspicious"]}
for t in ("net", "co", "info"):
    v = cr["majestic_flag_rate_by_tld"][t]
    if v["rows"] >= 20:
        gate[f"Majestic .{t} false warnings under 10%"] = v["flag_rate"] < 0.10
report["release_gate"] = {"candidate": CAND, "checks": gate, "pass": all(gate.values())}
json.dump(report, open(out_path, "w"), indent=1)

for pname, part in report["parts"].items():
    print(f"== {pname}")
    for name, r in part.items():
        a, b = r["at_suspicious"], r["at_high"]
        f = lambda v: "-" if v is None else f"{v:.4f}"  # noqa: E731
        print(f"  {name:20s} suspicious: recall={f(a['recall'])} fpr={f(a['fpr'])} | high: recall={f(b['recall'])} fpr={f(b['fpr'])}"
              f" | recall@own1%={f(r.get('recall_at_own_1pct_fpr', {}).get('recall'))} | pr_auc={f(r.get('ranking', {}).get('pr_auc'))}")
        for k, v in r["by_source"].items():
            print(f"      {k:32s} n={v['rows']:7d} flagged={v['flag_rate_suspicious']:.4f} high={v['flag_rate_high']:.4f}")
        print("      legit by tld:", {t: round(v["flag_rate"], 4) for t, v in r["legit_flag_rate_by_tld"].items()})
        print("      Majestic by tld:", r["majestic_flag_rate_by_tld"])
        if "or_rules" in r:
            print("      model or rules:", {k: round(v, 4) for k, v in r["or_rules"].items()})
print("parity", report["parity_batch_vs_engine"], "features", report["feature_parity_max_abs"])
print(f"== release gate for {CAND}: {'PASS' if report['release_gate']['pass'] else 'FAIL'}")
for check, ok in gate.items():
    print(f"  {'pass' if ok else 'FAIL'}  {check}")
