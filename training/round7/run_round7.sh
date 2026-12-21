#!/bin/sh
# Round 7, end to end: round 6's sources (only missing files are downloaded), the
# dataset rebuilt with today's server feature code (schema 1.1.0), candidates without
# the per-TLD score, selection on validation, export of xgb-multisource-v3, and v1 vs
# v3 with the release gate. A step whose output already exists is skipped, so an
# interrupted run can be started again.
#   sh training/round7/run_round7.sh            (from the repository root)
#   PYTHON=python XGB_DEVICE=cuda sh ...        (Colab with a GPU)
# Needs data/day1/phishtank.csv.gz and data/day1/majestic_million.csv (training/day1/README.md).
set -eu
cd "$(dirname "$0")/../.."
P=${PYTHON:-.venv/Scripts/python.exe}
case "$P" in /*) ;; */*) P="$PWD/$P" ;; esac  # the steps below run from training/round6
export PYTHON="$P"
export PG_ROUND=${PG_ROUND:-round7}
D=data/$PG_ROUND
mkdir -p "$D/build" "$D/work/runs"

echo "== 1/6 sources (round 6's files in data/round6/raw)"
sh training/round6/run_round6.sh sources
echo "== 2/6 dataset with today's feature code"
[ -s "$D/build/build_audit.json" ] && [ -s "$D/build/rows.parquet" ] && [ -s "$D/build/X.npy" ] ||
  (cd training/round6 && "$P" -X faulthandler -u build_dataset.py)
echo "== 3/6 split (same seed as round 6)"
[ -s "$D/build/split.npz" ] || (cd training/round6 && "$P" split_audit.py > "../../$D/work/split_audit.log")
echo "== 4/6 training"
sh training/round7/train_queue7.sh
echo "== 5/6 selection and export"
(cd training/round6 && "$P" select_model.py r7_ && "$P" export_selected.py "../../$D/work/export/xgb-multisource-v3" xgb-multisource-v3)
echo "== 6/6 v1 vs v3 and the release gate"
(cd training/round6 && "$P" eval6.py "../../$D/work/export/xgb-multisource-v3" "../../$D/work/eval7.json")
