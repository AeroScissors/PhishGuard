#!/bin/sh
# Round 7 candidates (r7_*) and a control (ctl7_*), one at a time on a single GPU.
# Every r7_ run zeroes tld_risk_score, the per-TLD score that made v1 (and v2's
# replacement) flag whole endings such as .net. The r7_bal_ runs also balance the
# classes inside each TLD. The control keeps the TLD score to show what dropping it
# costs on validation; select_model.py never picks it.
set -eu
cd "$(dirname "$0")/../round6"
P=${PYTHON:-../../.venv/Scripts/python.exe}
export PG_ROUND=${PG_ROUND:-round7}
RUNS=../../data/$PG_ROUND/work/runs
run_candidate() {
  run=$1
  if [ -s "$RUNS/$run/val.json" ] && [ -s "$RUNS/$run/val_proba.npy" ] && [ -s "$RUNS/$run/scratch_model.pkl" ]; then
    echo "$run is complete"
    return
  fi
  "$P" train_candidate.py "$run" xgboost "$2"
}
Z='"zero_features":["tld_risk_score"]'
BAL='"tld_balanced":true'
D12_03='"max_depth":12,"learning_rate":0.03,"n_estimators":5000,"min_child_weight":4,"reg_lambda":3.0'
D12_05='"max_depth":12,"learning_rate":0.05,"n_estimators":3000,"min_child_weight":4,"reg_lambda":3.0'
D10_05='"max_depth":10,"learning_rate":0.05,"n_estimators":3000,"min_child_weight":4,"reg_lambda":3.0'
RUN_NAMES="r7_d12_lr03 r7_d12_lr05 r7_d10_lr05 r7_bal_d12_lr03 r7_bal_d12_lr05 r7_bal_d10_lr05 ctl7_with_tld"
run_candidate r7_d12_lr03 "{$D12_03,$Z}"
run_candidate r7_d12_lr05 "{$D12_05,$Z}"
run_candidate r7_d10_lr05 "{$D10_05,$Z}"
run_candidate r7_bal_d12_lr03 "{$D12_03,$Z,$BAL}"
run_candidate r7_bal_d12_lr05 "{$D12_05,$Z,$BAL}"
run_candidate r7_bal_d10_lr05 "{$D10_05,$Z,$BAL}"
run_candidate ctl7_with_tld "{$D12_05}"

# shellcheck disable=SC2086  # RUN_NAMES is a word list on purpose
"$P" -c '
import json
import sys
from pathlib import Path

runs = Path(sys.argv[1])
results = [json.dumps(json.loads((runs / name / "val.json").read_text(encoding="utf-8"))) for name in sys.argv[2:]]
pending = runs / "results.jsonl.tmp"
pending.write_text("\n".join(results) + "\n", encoding="utf-8")
pending.replace(runs / "results.jsonl")
' "$RUNS" $RUN_NAMES
