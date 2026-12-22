"""Export the locked model as a server-loadable artifact directory: model.json (the XGBoost model and the three character
models in one file, bundle format_version 2), manifest.json, metrics.json. The test part's metrics use the character score the server computes
(numpy), at the thresholds locked on validation.

usage: python export9.py OUT_DIR MODEL_ID
"""
import datetime
import json
import shutil
import sys
from pathlib import Path

import numpy as np
import xgboost as xgb
from common9 import B, CHAR_FEATURE, NAMES64, W, legit_weights, load, metrics, numpy_char_scores, ranking, with_char_score

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from phishguard_detection.providers.artifacts import read_manifest, sha256_file, validate_artifact
from phishguard_detection.providers.char_model import CharEnsemble, write_bundle
from phishguard_detection.providers.xgboost_model import XGBoostModel

sel = json.loads(Path(W + "selection.json").read_text(encoding="utf-8"))
out, model_id = Path(sys.argv[1]), sys.argv[2]
assert sel["char"], "the selected run has no character score"
rows, X = load()
s = np.load(B + "split.npz")
va, te = s["val"], s["test"]
cnn_dicts = json.loads(Path(W + "char_models.json").read_text(encoding="utf-8"))
cnn = CharEnsemble(cnn_dicts)
booster = xgb.Booster()
booster.load_model(f"{W}runs/{sel['selected_run']}/booster.json")
assert tuple(booster.feature_names) == NAMES64
xgb_json = bytes(booster.save_raw("json"))
bundle = write_bundle(xgb_json, cnn_dicts)
if out.exists():
    shutil.rmtree(out)
out.mkdir(parents=True)
(out / "model.json").write_bytes(bundle)
server = XGBoostModel.from_bytes(xgb_json, CHAR_FEATURE)

# verification samples: 64 inputs per row, the last the numpy character score; probability from the server's own XGBoost loader
rng = np.random.default_rng(7)
test_np = numpy_char_scores(cnn, rows, te, "test")
pos = {int(i): k for k, i in enumerate(te)}
pick_va, pick_te = rng.choice(va, 250, replace=False), rng.choice(te, 250, replace=False)
vscore = cnn.scores(list(rows.char_text.values[pick_va]))
check = np.vstack([np.hstack([X[pick_va], vscore[:, None]]), np.hstack([X[pick_te], test_np[[pos[int(i)] for i in pick_te]][:, None]])])
samples = [{"features": [float(v) for v in r], "probability": float(server.predict_proba(r.tolist()))} for r in check]
# the trained model zeroes tld_risk_score; the served vector keeps its real value, which the trees must ignore
ref = booster.predict(xgb.DMatrix(with_char_score(check[:, :63], check[:, 63]), feature_names=list(NAMES64)))
worst = float(np.max(np.abs(ref - np.array([x["probability"] for x in samples]))))
print("max |trained model - server loader| on the 500 verification rows:", worst)
assert worst < 1e-6, worst

th = sel["thresholds"]
yt, lwt = rows.label.values[te], legit_weights(rows, te)
pt = booster.predict(xgb.DMatrix(with_char_score(X[te], test_np), feature_names=list(NAMES64)))
m_s, m_h = metrics(yt, pt, th["suspicious"], lwt), metrics(yt, pt, th["high"], lwt)
audit = json.loads(Path(B + "build_audit.json").read_text(encoding="utf-8"))
char = json.loads(Path(W + "char_report.json").read_text(encoding="utf-8"))
manifest = {
    "format_version": 1, "model_id": model_id, "model_version": "1.0.0", "algorithm": "xgboost.sklearn.XGBClassifier + char_cnn_v1 x3 (seed ensemble)",
    "artifact_format": "xgboost_char_stack", "artifact_file": "model.json", "artifact_sha256": sha256_file(out / "model.json"),
    "feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_names": list(NAMES64), "training_date": datetime.date.today().isoformat(),
    "dataset_provenance": ("URL text only, no page visited. Phishing: PhiUSIIL (Prasad and Chandra 2024, CC BY 4.0, labels inverted to 1=phishing), "
        "Phishing.Database INACTIVE links (mitchellkrogza, MIT), ealvaradob/phishing-dataset urls.json (Hugging Face), PhishTank verified online "
        "snapshot of 2026-12-16 (PhishTank terms). Legitimate: Common Crawl CC-MAIN-2026-25 URL index (open-index/ccrawl-urls mirror; status 200 "
        "HTML pages, deep links and home pages, max 2 per site per shard), PhiUSIIL legitimate (40,000 sampled), ealvaradob legitimate. Same frozen "
        "source files as rounds 6 and 7. Duplicates, conflicting labels and Common Crawl rows on listed phishing domains removed; at most 5 URLs per "
        "source, label and registrable domain. See training/round9/README.md."),
    "metrics": {"precision": round(m_s["precision"], 6), "recall": round(m_s["recall"], 6), "f1": round(m_s["f1"], 6), "false_positive_rate": round(m_s["fpr"], 6)},
    "evaluation_methodology": (f"Stacked model: {char['seeds']} character-level CNNs (dim 32, widths 3/5/7, {char['filters']} filters per width; configuration {char['chosen']}: "
        f"{json.dumps(char['chosen_params'])}, seeds 0 to {char['seeds'] - 1}, early-stopped on validation) read the host without its "
        f"public suffix, then the path and query, and their score (the sigmoid of the averaged logits; out-of-fold on training rows, {char['folds']}-fold GroupKFold by registrable domain, "
        "each fold model trained its seed's best epoch) "
        f"is the 64th input of an XGBoost model ({json.dumps(sel['params'])}, {sel['best_iteration'] + 1} boosting rounds by early stopping on "
        f"validation) next to the {len(FEATURE_NAMES)} features of schema {FEATURE_SCHEMA_VERSION}, with tld_risk_score set to 0 in training so the "
        f"model does not use it{'; inside each top-level domain with both classes, phishing and legitimate URLs got equal weight' if sel['tld_balanced'] else ''}. "
        f"Pool split by registrable domain (GroupShuffleSplit, seed 42): {len(s['train'])} training, {len(va)} validation, {len(te)} test URLs, no "
        "site in two parts. Training weights give each class half the weight and, within a class, home pages and deep links equal weight. Model, "
        "hyperparameters and both thresholds chosen on validation only (suspicious: best validation F1 among thresholds with a shape-balanced "
        "false-warning rate of at most 1.5%; high: 0.1%). Metrics above: test part at the suspicious threshold "
        f"{th['suspicious']:.6f} (unweighted FPR). Independent evaluation on domain-disjoint sets never used for training, tuning or thresholds is in "
        "training/round9/README.md and eval9.json."),
    "decision_threshold": round(th["suspicious"], 6),
    "recommended_thresholds": {"suspicious": round(th["suspicious"], 6), "high": round(th["high"], 6), "selected_on": "validation", "method": th["method"]},
    "verification_samples": samples,
}
(out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
(out / "metrics.json").write_text(json.dumps({"test_at_suspicious": m_s, "test_at_high": m_h, "test_ranking": ranking(yt, pt, lwt), "character_model": char,
    "dataset_rows": audit["final_counts"], "selection": {k: sel[k] for k in ("selected_run", "params", "best_iteration", "thresholds", "locked_at", "rule")}},
    indent=2, default=str) + "\n", encoding="utf-8")
rep = validate_artifact(out, read_manifest(out))
print(rep.ok, rep.messages)
assert rep.ok
print(json.dumps({"test_at_suspicious": m_s, "test_at_high": m_h}, indent=1))
