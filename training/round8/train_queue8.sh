#!/bin/sh
# Round 8 candidates (r8_*, X plus the character score, tld_risk_score zeroed) and one control (ctl8_*, the same
# without the character score, so it shows what the CNN adds; select8.py never picks it). One at a time.
# r8_bal_ runs also balance the classes inside each top-level domain (round 7). PG_SMOKE=1: one candidate, short.
set -eu
cd "$(dirname "$0")"
P=${PYTHON:-../../.venv/Scripts/python.exe}
RUNS=../../data/${PG_ROUND:-round8}/work/runs
run_candidate() {
  if [ -s "$RUNS/$1/val.json" ] && [ -s "$RUNS/$1/val_proba.npy" ] && [ -s "$RUNS/$1/booster.json" ]; then
    echo "$1 is complete"
    return
  fi
  "$P" train_candidate8.py "$1" "$2"
}
if [ "${PG_SMOKE:-0}" = 1 ]; then
  run_candidate r8_d10_lr05 '{"max_depth":10,"learning_rate":0.05,"n_estimators":300,"tld_balanced":false,"char":true}'
  run_candidate ctl8_no_char '{"max_depth":10,"learning_rate":0.05,"n_estimators":300,"tld_balanced":false,"char":false}'
  exit 0
fi
for depth in 12 10 8; do
  for lr in 05 03; do
    n=3000; [ "$lr" = 03 ] && n=5000
    run_candidate "r8_d${depth}_lr$lr" "{\"max_depth\":$depth,\"learning_rate\":0.$lr,\"n_estimators\":$n,\"tld_balanced\":false,\"char\":true}"
    run_candidate "r8_bal_d${depth}_lr$lr" "{\"max_depth\":$depth,\"learning_rate\":0.$lr,\"n_estimators\":$n,\"tld_balanced\":true,\"char\":true}"
  done
done
run_candidate ctl8_no_char '{"max_depth":12,"learning_rate":0.05,"n_estimators":3000,"tld_balanced":false,"char":false}'
