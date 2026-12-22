"""Lock the model choice and thresholds from VALIDATION results only, before any
look at the test split or the independent sets. Writes selection.json."""
import json, hashlib, datetime, numpy as np
from common5 import *
SERVABLE = {"xgboost", "random_forest", "extra_trees", "gradient_boosting", "logistic_regression"}
res = [json.loads(l) for l in open("/home/trainer/work/runs/results.jsonl")]
table = sorted(res, key=lambda r: -r["val_at_fpr_0.01"]["recall"])
best_any = table[0]
best = next(r for r in table if r["algo"] in SERVABLE)
rows, X = load(); va = np.load(B + "split.npz")["val"]; y = rows.label.values[va]; lw = legit_weights(rows, va)
p = np.load(f"/home/trainer/work/runs/{best['name']}/val_proba.npy")
sus = thr_at_fpr(y, p, 0.01, lw); high = thr_at_fpr(y, p, 0.001, lw)
sel = {"locked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
       "rule": "highest validation recall at a shape-balanced validation FPR of 1% among formats the server can load securely",
       "selected_run": best["name"], "algorithm": best["algo"], "params": best["params"],
       "best_iteration": best.get("best_iteration"),
       "best_overall_run": best_any["name"], "best_overall_algo": best_any["algo"],
       "thresholds": {"suspicious": sus, "high": high, "selected_on": "validation",
                      "method": "suspicious: shape-balanced validation FPR 1%; high: shape-balanced validation FPR 0.1%"},
       "validation_at_suspicious": metrics(y, p, sus, lw), "validation_at_high": metrics(y, p, high, lw),
       "val_proba_sha256": hashlib.sha256(p.tobytes()).hexdigest(),
       "leaderboard": [{"run": r["name"], "algo": r["algo"], "val_recall_at_fpr_1pct": round(r["val_at_fpr_0.01"]["recall"], 4),
                        "val_recall_at_fpr_0.5pct": round(r["val_at_fpr_0.005"]["recall"], 4), "val_pr_auc": round(r["val"]["pr_auc"], 4),
                        "fit_seconds": r["fit_seconds"]} for r in table]}
json.dump(sel, open("/home/trainer/work/selection.json", "w"), indent=1)
print(json.dumps({k: sel[k] for k in ("selected_run", "best_overall_run", "thresholds")}, indent=1))
for r in sel["leaderboard"]: print(r)
