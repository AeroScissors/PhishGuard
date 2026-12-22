"""Lock the model choice and both thresholds from VALIDATION results only, before any test or independent row is scored.
Rule (fixed before training, training/round9/README.md): each r9_ candidate's warning threshold is the one with the best F1 among thresholds
whose shape-balanced validation false-warning rate is at most 1.5%; the block threshold is at 0.1%. The candidate with the highest validation
F1 at its warning threshold is selected. ctl9_ runs are controls and can never be selected. Writes selection.json.
"""
import datetime
import hashlib
import json
from pathlib import Path

import numpy as np
from common9 import B, BLOCK_FPR, W, WARN_FPR, legit_weights, load, metrics, thr_at_fpr, warning_threshold

rows, _ = load()
va = np.load(B + "split.npz")["val"]
y, lw = rows.label.values[va], legit_weights(rows, va)
table = []
for d in sorted(Path(W, "runs").iterdir()):
    if not (d / "val.json").exists():
        continue
    res, p = json.loads((d / "val.json").read_text(encoding="utf-8")), np.load(d / "val_proba.npy")
    warn = round(warning_threshold(y, p, lw, WARN_FPR), 6)  # thresholds are stored with 6 decimals, as the manifest does
    table.append({**res, "warning_threshold": warn, "val_at_warning": metrics(y, p, warn, lw), "p": p, "control": d.name.startswith("ctl9_")})
cands = sorted((t for t in table if not t["control"]), key=lambda t: -t["val_at_warning"]["f1"])
best = cands[0]
block = round(thr_at_fpr(y, best["p"], BLOCK_FPR, lw), 6)
assert best["val_at_warning"]["fpr_shape_balanced"] <= WARN_FPR
high_moved = block <= best["warning_threshold"]  # the F1 optimum fell below the 0.1% point: the block level must stay above the warning level
if high_moved:
    block = round((best["warning_threshold"] + 1) / 2, 6)


def row(t):
    return {"run": t["name"], "val_f1_at_warning": round(t["val_at_warning"]["f1"], 4), "val_recall": round(t["val_at_warning"]["recall"], 4),
            "val_precision": round(t["val_at_warning"]["precision"], 4), "val_shape_balanced_fpr": round(t["val_at_warning"]["fpr_shape_balanced"], 4),
            "val_pr_auc": round(t["val_ranking"]["pr_auc"], 4), "char": t["char"], "tld_balanced": t["tld_balanced"], "fit_seconds": t["fit_seconds"]}


sel = {"locked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
       "rule": "highest validation F1 at the warning threshold; the warning threshold is the best-F1 threshold among those with a shape-balanced "
               "validation false-warning rate of at most 1.5%; candidates are the r9_ runs, fixed before training (see training/round9/README.md)",
       "selected_run": best["name"], "params": best["params"], "char": best["char"], "tld_balanced": best["tld_balanced"], "best_iteration": best["best_iteration"],
       "thresholds": {"suspicious": best["warning_threshold"], "high": block, "selected_on": "validation", "high_moved_above_warning": high_moved,
                      "method": "suspicious: best validation F1 among thresholds with a shape-balanced validation FPR of at most 1.5%; high: shape-balanced validation FPR 0.1%"},
       "validation_at_suspicious": best["val_at_warning"], "validation_at_high": metrics(y, best["p"], block, lw),
       "val_proba_sha256": hashlib.sha256(best["p"].tobytes()).hexdigest(),
       "leaderboard": [row(t) for t in cands], "controls": [row(t) for t in table if t["control"]]}
Path(W + "selection.json").write_text(json.dumps(sel, indent=1), encoding="utf-8")
print(json.dumps({k: sel[k] for k in ("selected_run", "thresholds")}, indent=1))
for r in sel["leaderboard"] + sel["controls"]:
    print(r)
