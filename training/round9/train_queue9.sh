#!/bin/sh
# Round 9 candidates (r9_*, X plus the character ensemble's score, tld_risk_score zeroed, no TLD-balanced weights) and one control
# (ctl9_no_char, the same without the character score; select9.py never picks it). One at a time, with round 8's train_candidate8.py.
# PG_SMOKE=1: one candidate and the control, short.
set -eu
cd "$(dirname "$0")/../round8"
P=${PYTHON:-../../.venv/Scripts/python.exe}
RUNS=../../data/${PG_ROUND:-round9}/work/runs
run_candidate() {
  if [ -s "$RUNS/$1/val.json" ] && [ -s "$RUNS/$1/val_proba.npy" ] && [ -s "$RUNS/$1/booster.json" ]; then
    echo "$1 is complete"
    return
  fi
  "$P" train_candidate8.py "$1" "$2"
}
if [ "${PG_SMOKE:-0}" = 1 ]; then
  run_candidate r9_d10_lr05 '{"max_depth":10,"learning_rate":0.05,"n_estimators":300,"tld_balanced":false,"char":true}'
  run_candidate ctl9_no_char '{"max_depth":10,"learning_rate":0.05,"n_estimators":300,"tld_balanced":false,"char":false}'
  exit 0
fi
for depth in 10 12; do
  for lr in 03 05; do
    n=3000; [ "$lr" = 03 ] && n=5000
    run_candidate "r9_d${depth}_lr$lr" "{\"max_depth\":$depth,\"learning_rate\":0.$lr,\"n_estimators\":$n,\"tld_balanced\":false,\"char\":true}"
  done
done
run_candidate ctl9_no_char '{"max_depth":12,"learning_rate":0.05,"n_estimators":3000,"tld_balanced":false,"char":false}'
