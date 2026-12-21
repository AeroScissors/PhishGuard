#!/bin/sh
# Round 6 candidates (v2_*) and controls (ctl_*), one at a time on a single GPU.
# Every v2_ run zeroes tld_risk_score; controls show what the data alone and the old
# TLD score do, and select_model.py never picks them.
set -eu
cd "$(dirname "$0")"
P=${PYTHON:-../../.venv/Scripts/python.exe}
RUNS=../../data/round6/work/runs
run_candidate() {
  run=$1
  if [ -s "$RUNS/$run/val.json" ] && [ -s "$RUNS/$run/val_proba.npy" ] && [ -s "$RUNS/$run/scratch_model.pkl" ]; then
    echo "$run is complete"
    return
  fi
  "$P" train_candidate.py "$run" xgboost "$2"
}
Z='"zero_features":["tld_risk_score"]'
run_candidate v2_xgb_d12_lr05 "{\"max_depth\":12,\"learning_rate\":0.05,\"n_estimators\":3000,\"min_child_weight\":4,\"reg_lambda\":3.0,$Z}"
run_candidate v2_xgb_d10_lr05 "{\"max_depth\":10,\"learning_rate\":0.05,\"n_estimators\":3000,\"min_child_weight\":4,\"reg_lambda\":3.0,$Z}"
run_candidate v2_xgb_d14_lr05 "{\"max_depth\":14,\"learning_rate\":0.05,\"n_estimators\":3000,\"min_child_weight\":4,\"reg_lambda\":3.0,$Z}"
run_candidate v2_xgb_d12_lr03 "{\"max_depth\":12,\"learning_rate\":0.03,\"n_estimators\":5000,\"min_child_weight\":4,\"reg_lambda\":3.0,$Z}"
run_candidate ctl_xgb_d12_v1recipe '{"max_depth":12,"learning_rate":0.05,"n_estimators":3000,"min_child_weight":4,"reg_lambda":3.0,"zero_features":["tld_abuse_score"]}'
run_candidate ctl_xgb_d12_both_tld '{"max_depth":12,"learning_rate":0.05,"n_estimators":3000,"min_child_weight":4,"reg_lambda":3.0}'

"$P" -c '
import json
import sys
from pathlib import Path

runs = Path(sys.argv[1])
names = sys.argv[2:]
results = [json.dumps(json.loads((runs / name / "val.json").read_text(encoding="utf-8"))) for name in names]
pending = runs / "results.jsonl.tmp"
pending.write_text("\n".join(results) + "\n", encoding="utf-8")
pending.replace(runs / "results.jsonl")
' "$RUNS" v2_xgb_d12_lr05 v2_xgb_d10_lr05 v2_xgb_d14_lr05 v2_xgb_d12_lr03 ctl_xgb_d12_v1recipe ctl_xgb_d12_both_tld
