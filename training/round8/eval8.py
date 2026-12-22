"""Round 8 evaluation: the shipped xgb-multisource-v1, the round 8 candidate (X plus the character model's score, batch path from the
exported bundle) and the heuristic rules, on the held-out test part and on the independent sets (never used for training, tuning or
thresholds; no site in common with the pool), then the release gate fixed before training
(training/round8/README.md). Each model is judged at its own warning threshold. The batch scores are checked against the server's own
per-URL path. Writes JSON to OUT and prints a table and the gate. PG_SMOKE=1 marks the output as a smoke run, not a result.

usage: python eval8.py CANDIDATE_DIR OUT_JSON
"""
import json
import multiprocessing
import os
import sys
from pathlib import Path

import numpy as np
import xgboost as xgb
from common8 import B, ROOT, W, load, metrics, numpy_char_scores, ranking
from rules8 import rule_scores

from phishguard_detection import extract_features
from phishguard_detection.providers.artifacts import load_model, read_manifest, validate_artifact
from phishguard_detection.providers.char_model import read_bundle
from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider

sys.path.insert(0, ROOT + "/ml_training_kit/scripts")

SMOKE = os.environ.get("PG_SMOKE") == "1"
# the rules' scores take a few minutes in one process; workers are forked now, before XGBoost starts its threads (no fork on Windows: one process)
POOL = multiprocessing.get_context("fork").Pool(min(int(os.environ.get("PG_WORKERS", "4")), os.cpu_count() or 1)) if "fork" in multiprocessing.get_all_start_methods() else None
V1 = Path(ROOT + "/models/xgb-multisource-v1")
cand_dir, out_path = Path(sys.argv[1]), sys.argv[2]
CAND = read_manifest(cand_dir).model_id
rows, X = load()
te = np.load(B + "split.npz")["test"]
ind = np.where(rows.role.values == "independent")[0]
rng = np.random.default_rng(11)

# v1: the server's checks, then XGBoost's own batch path; the candidate: the bundle's XGBoost part and character model
m1 = read_manifest(V1)
assert validate_artifact(V1, m1).ok
v1_engine, bst1 = load_model(V1, m1), xgb.Booster()
bst1.load_model(str(V1 / m1.artifact_file))
mc = read_manifest(cand_dir)
rep = validate_artifact(cand_dir, mc)
assert rep.ok, rep.messages
xgb_bytes, cnn = read_bundle(json.loads((cand_dir / mc.artifact_file).read_text(encoding="utf-8")))
bstc = xgb.Booster()
bstc.load_model(bytearray(xgb_bytes))
prov = SklearnDetectionProvider.from_directory(cand_dir)

CS = np.full(len(rows), np.nan)  # the character score the server computes (numpy), for the rows evaluated
CS[te], CS[ind] = numpy_char_scores(cnn, rows, te, "test"), numpy_char_scores(cnn, rows, ind, "independent")
torch_cs = np.load(W + "char_scores.npy")


def batch_v1(idx):
    return bst1.predict(xgb.DMatrix(X[idx], feature_names=list(m1.feature_names)))


def batch_cand(idx):
    return bstc.predict(xgb.DMatrix(np.hstack([X[idx], CS[idx][:, None]]), feature_names=list(mc.feature_names)))


models = {"xgb-multisource-v1": {"batch": batch_v1, "sus": m1.recommended_thresholds["suspicious"], "high": m1.recommended_thresholds["high"]},
          CAND: {"batch": batch_cand, "sus": mc.recommended_thresholds["suspicious"], "high": mc.recommended_thresholds["high"]}}
report = {"smoke": SMOKE, "thresholds": {n: {"suspicious": m["sus"], "high": m["high"]} for n, m in models.items()}, "parity": {}}
report["thresholds"]["rules"] = {"suspicious": 0.30, "high": 0.60}
report["server_check"] = rep.messages

# parity: batch path against the server's per-URL path, on 2,000 random held-out and independent rows
chk = rng.choice(np.concatenate([ind, te]), min(2000, len(ind) + len(te)), replace=False)
eng_c = np.array([prov.probability(prov.vector_for(extract_features(rows.served_url.values[i]))) for i in chk])
eng_1 = np.array([v1_engine.predict_proba(X[i].tolist()) for i in chk])
report["parity"] = {"rows": int(len(chk)), CAND: float(np.max(np.abs(batch_cand(chk) - eng_c))), "xgb-multisource-v1": float(np.max(np.abs(batch_v1(chk) - eng_1))),
                    "char_numpy_vs_torch_max_abs": float(np.nanmax(np.abs(CS[np.concatenate([te, ind])] - torch_cs[np.concatenate([te, ind])])))}
assert report["parity"][CAND] < 1e-6 and report["parity"]["xgb-multisource-v1"] < 1e-6, report["parity"]
# the stored feature matrix equals features recomputed by the server code (training and serving use the same features)
fchk = rng.choice(ind, 1500, replace=False)
report["feature_parity_max_abs"] = max(float(np.max(np.abs(np.array(extract_features(rows.served_url.values[i]).vector) - X[i]))) for i in fchk)
assert report["feature_parity_max_abs"] == 0.0, report["feature_parity_max_abs"]


def scores(idx):
    sc = {name: md["batch"](idx) for name, md in models.items()}
    urls = list(rows.served_url.values[idx])
    parts = [urls[i:i + 5000] for i in range(0, len(urls), 5000)]
    sc["rules"] = np.array([x for part in (POOL.map(rule_scores, parts) if POOL else map(rule_scores, parts)) for x in part])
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
        for lab, shp in ((1, "home"), (1, "deep"), (0, "home"), (0, "deep")):
            mk = (y == lab) & (sh == shp)
            r[f"{'phish' if lab else 'legit'}_{shp}_flag_rate"] = float((p[mk] >= s).mean()) if mk.any() else None
        r["by_source"] = {}
        for sname, lab in sorted(set(zip(src.tolist(), y.tolist(), strict=True))):
            mk = (src == sname) & (y == lab)
            r["by_source"][f"{sname} ({'phishing' if lab else 'legitimate'})"] = {
                "rows": int(mk.sum()), "flag_rate_suspicious": float((p[mk] >= s).mean()), "flag_rate_high": float((p[mk] >= h).mean())}
        legit = y == 0
        r["legit_flag_rate_by_tld"] = {t: {"rows": int((legit & (tld == t)).sum()), "flag_rate": float((p[legit & (tld == t)] >= s).mean())}
                                       for t in ("com", "net", "org", "info", "biz", "io", "app", "dev", "co") if (legit & (tld == t)).sum() >= 50}
        popular = legit & (src == "majestic_top30k")
        r["majestic_flag_rate_by_tld"] = {}
        for suffix in ("net", "co", "info", "app"):
            mk = popular & (tld == suffix)
            r["majestic_flag_rate_by_tld"][suffix] = {"rows": int(mk.sum()), "flag_rate": float((p[mk] >= s).mean()) if mk.any() else None}
        out[name] = r
    return out


report["parts"] = {}
for pname, idx in (("test", te), ("independent", ind)):
    report["parts"][pname] = block(idx, scores(idx))


# The OpenPhish feed check was removed: OpenPhish's terms require prior written consent for product development (training/day1/README.md).

ci, vi = report["parts"]["independent"][CAND], report["parts"]["independent"]["xgb-multisource-v1"]
majestic = "majestic_top30k (legitimate)"
fmt = lambda v: "-" if v is None else f"{v:.4f}"  # noqa: E731
net_c, net_v = ci["majestic_flag_rate_by_tld"]["net"]["flag_rate"], vi["majestic_flag_rate_by_tld"]["net"]["flag_rate"]
gate = {"(a) test F1 at the warning threshold is at least 0.92": (report["parts"]["test"][CAND]["at_suspicious"]["f1"] or 0) >= 0.92,
        "(b1) independent false-warning rate is at most v1's": ci["at_suspicious"]["fpr"] <= vi["at_suspicious"]["fpr"],
        "(b2) independent recall is at least v1's": ci["at_suspicious"]["recall"] >= vi["at_suspicious"]["recall"],
        "(c) Majestic top-30,000 false warnings are at most v1's": ci["by_source"][majestic]["flag_rate_suspicious"] <= vi["by_source"][majestic]["flag_rate_suspicious"],
        "(d) Majestic .net false warnings are at most v1's": net_c is not None and net_v is not None and net_c <= net_v}
report["release_gate"] = {"candidate": CAND, "checks": gate, "pass": all(gate.values()), "smoke": SMOKE}
Path(out_path).write_text(json.dumps(report, indent=1), encoding="utf-8")

for pname, part in report["parts"].items():
    print(f"== {pname}")
    for name, r in part.items():
        a, b = r["at_suspicious"], r["at_high"]
        print(f"  {name:20s} warning: f1={fmt(a['f1'])} precision={fmt(a['precision'])} recall={fmt(a['recall'])} fpr={fmt(a['fpr'])} | block: recall={fmt(b['recall'])} fpr={fmt(b['fpr'])}"
              f" | pr_auc={fmt(r.get('ranking', {}).get('pr_auc'))}")
        print(f"      confusion at warning: {a['confusion']}")
        for k, v in r["by_source"].items():
            print(f"      {k:32s} n={v['rows']:7d} flagged={v['flag_rate_suspicious']:.4f} high={v['flag_rate_high']:.4f}")
        print("      Majestic by tld:", {t: (v["rows"], fmt(v["flag_rate"])) for t, v in r["majestic_flag_rate_by_tld"].items()})
print("parity", report["parity"], "features", report["feature_parity_max_abs"])
if SMOKE:
    print("== SMOKE RUN: a few thousand rows per source; the gate below is NOT a result")
print(f"== release gate for {CAND}: {'PASS' if report['release_gate']['pass'] else 'FAIL'}" + (" (SMOKE, not a result)" if SMOKE else ""))
for check, ok in gate.items():
    print(f"  {'pass' if ok else 'FAIL'}  {check}")
if not report["release_gate"]["pass"] and not SMOKE:
    print("The candidate did not pass: nothing ships.")
