"""Export the locked model to a server-loadable artifact directory (XGBoost JSON or
PhishGuard tree JSON) with verification samples and a manifest; validate it with the
server's own validate_artifact. Test-split metrics go in the manifest (pool test part,
domain-disjoint from train/validation); the independent evaluation is separate."""
import sys, json, pickle, shutil, datetime, numpy as np
from pathlib import Path
from common5 import *
from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from phishguard_detection.providers.artifacts import read_manifest, sha256_file, validate_artifact
from phishguard_detection.providers.tree_export import export_sklearn_tree_model, export_xgboost_model
sel = json.load(open(W + "selection.json"))
out = Path(sys.argv[1]); model_id = sys.argv[2]
rows, X = load(); s = np.load(B + "split.npz"); va, te = s["val"], s["test"]
d = pickle.load(open(f"{W}runs/{sel['selected_run']}/scratch_model.pkl", "rb")); model = d["model"]
assert d["keep"] == list(range(len(FEATURE_NAMES)))
if out.exists(): shutil.rmtree(out)
out.mkdir(parents=True)
rng = np.random.default_rng(7)
check = X[np.concatenate([rng.choice(va, 1500, replace=False), rng.choice(te, 1500, replace=False)])]
if sel["algorithm"] == "xgboost":
    fmt, art = "xgboost_json", out / "model.json"
    samples = export_xgboost_model(model, check, art, n_samples=500)
    algo_path = "xgboost.sklearn.XGBClassifier"
else:
    fmt, art = "phishguard_tree_json", out / "model.json"
    samples = export_sklearn_tree_model(model, check, art, n_samples=500)
    algo_path = f"{type(model).__module__}.{type(model).__name__}"
th = sel["thresholds"]
yt = rows.label.values[te]; pt = model.predict_proba(X[te])[:, 1]; lwt = legit_weights(rows, te)
m_s = metrics(yt, pt, th["suspicious"], lwt); m_h = metrics(yt, pt, th["high"], lwt)
zero = sel.get("zero_features", ["tld_risk_score"])  # round 6 selections predate the field; all its candidates zeroed tld_risk_score
zero_text = (f", with {' and '.join(zero)} set to 0 in training so the model does not use it (a per-TLD score let the model "
             "flag whole endings such as .net)") if zero else ""
tld_text = ("; then, inside each top-level domain with both classes, phishing and legitimate URLs equal weight (each scale factor "
            f"capped at {TLD_SCALE_CAP:g}x), so the ending alone predicts nothing") if sel.get("tld_balanced") else ""
audit = json.load(open(B + "build_audit.json"))
manifest = {
    "format_version": 1, "model_id": model_id, "model_version": "1.0.0", "algorithm": algo_path,
    "artifact_format": fmt, "artifact_file": art.name, "artifact_sha256": sha256_file(art),
    "feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_names": list(FEATURE_NAMES),
    "training_date": datetime.date.today().isoformat(),
    "dataset_provenance": ("URL text only, no page visited. Phishing: PhiUSIIL (Prasad and Chandra 2024, CC BY 4.0, labels inverted to 1=phishing), "
        "Phishing.Database INACTIVE links (mitchellkrogza, MIT), ealvaradob/phishing-dataset urls.json (Hugging Face), PhishTank verified online "
        "snapshot of 2026-12-16 (PhishTank terms). Sources other than PhishTank downloaded 2026-12-17. Legitimate: Common Crawl "
        "CC-MAIN-2026-25 URL index (open-index/ccrawl-urls mirror; status 200 HTML pages, deep links and home pages, max 2 per site per shard), "
        "PhiUSIIL legitimate (40,000 sampled), ealvaradob legitimate. Duplicates, conflicting labels and Common Crawl rows on listed phishing "
        "domains removed; at most 5 URLs per source, label and registrable domain. See training/" + ROUND + "/README.md."),
    "metrics": {"precision": round(m_s["precision"], 6), "recall": round(m_s["recall"], 6), "f1": round(m_s["f1"], 6),
                "false_positive_rate": round(m_s["fpr"], 6)},
    "evaluation_methodology": (f"{sel['algorithm']} ({json.dumps(sel['params'])}, {sel.get('best_iteration')} boosting rounds by early stopping on validation) "
        f"on the {len(FEATURE_NAMES)} features of feature schema {FEATURE_SCHEMA_VERSION}{zero_text}. Pool split by registrable domain (GroupShuffleSplit, seed 42): "
        f"{len(s['train'])} training, {len(va)} validation, {len(te)} test URLs, no site in two parts. Training weights give each class half the weight "
        f"and, within a class, home pages and deep links equal weight{tld_text}. Model, hyperparameters and both thresholds chosen on validation only "
        "(suspicious: validation FPR 1% with home and deep legitimate links weighted equally; high: 0.1%). Metrics above: test part at the "
        f"suspicious threshold {th['suspicious']:.6f} (unweighted FPR). Independent evaluation on domain-disjoint sets that were never used for "
        f"training, tuning or thresholds is in training/{ROUND}/README.md."),
    "decision_threshold": round(th["suspicious"], 6),
    "recommended_thresholds": {"suspicious": round(th["suspicious"], 6), "high": round(th["high"], 6), "selected_on": "validation",
                               "method": th["method"]},
    "verification_samples": samples,
}
(out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
(out / "metrics.json").write_text(json.dumps({"test_at_suspicious": m_s, "test_at_high": m_h, "test_ranking": ranking(yt, pt, lwt),
    "selection": {k: sel[k] for k in ("selected_run", "algorithm", "params", "best_iteration", "thresholds", "locked_at", "rule")}}, indent=2) + "\n")
rep = validate_artifact(out, read_manifest(out))
print(rep.ok, rep.messages); assert rep.ok
print(json.dumps({"test_at_suspicious": m_s, "test_at_high": m_h}, indent=1))
# parity with the evaluated (sklearn) model, through the server provider path
from phishguard_detection.providers.xgboost_model import XGBoostModel
if fmt == "xgboost_json":
    srv = XGBoostModel.from_file(art); idx = rng.choice(te, 2000, replace=False)
    a = model.predict_proba(X[idx])[:, 1]; b = np.array([srv.predict_proba(r.tolist()) for r in X[idx]])
    print("max |sklearn - server| on 2000 test rows:", float(np.max(np.abs(a - b)))); assert np.max(np.abs(a - b)) < 1e-6
