#!/bin/sh
# Round 8, end to end: the frozen round 6 sources, the dataset (with the character model's text per row), the character
# CNN, XGBoost candidates on X plus its score, selection on validation, export of xgb-charstack-v1, and the evaluation
# with the release gate. A step whose output already exists is skipped, so an interrupted run can be started again.
#   sh training/round8/run_round8.sh                       (from the repository root)
#   PYTHON=python XGB_DEVICE=cuda sh training/round8/run_round8.sh      (Kaggle with a GPU)
#   PG_SMOKE=1 sh training/round8/run_round8.sh            (a few thousand rows per source, a few minutes, into data/round8-smoke)
# Needs PyTorch, data/round6/raw and data/day1/{phishtank.csv.gz,majestic_million.csv}; nothing is downloaded.
set -eu
cd "$(dirname "$0")/../.."
P=${PYTHON:-.venv/Scripts/python.exe}
case "$P" in /*|?:*) ;; */*) P="$PWD/$P" ;; esac
export PYTHON="$P"
if [ "${PG_SMOKE:-0}" = 1 ]; then
  export PG_ROUND=round8-smoke PG_SMOKE=1 PG_SMOKE_ROWS=${PG_SMOKE_ROWS:-3000} PG_WORKERS=${PG_WORKERS:-4}
  CNN="--filters 32 --max-epochs 2 --folds 2"
  echo "== SMOKE RUN: $PG_SMOKE_ROWS rows per source, 2 epochs, 2 folds; its results mean nothing"
else
  export PG_ROUND=${PG_ROUND:-round8}
  CNN="--filters 128 --max-epochs 12 --folds 5"
fi
export PG_CHAR_TEXT=1
D=data/$PG_ROUND
mkdir -p "$D/build" "$D/work/runs" "$D/work/logs"
for f in data/day1/phishtank.csv.gz data/day1/majestic_million.csv data/round6/raw/hf/phiusiil_meta.parquet data/round6/raw/phdb/phishing-links-ACTIVE.txt \
         data/round6/raw/cc/cc_train_00000.parquet; do
  [ -s "$f" ] || { echo "missing frozen source $f (round 8 does not download sources; see training/round8/README.md)" >&2; exit 1; }
done

echo "== 1/7 dataset (round 6 code and seeds, today's features, character text per row)"
[ -s "$D/build/build_audit.json" ] && [ -s "$D/build/rows.parquet" ] && [ -s "$D/build/X.npy" ] ||
  "$P" -X faulthandler -u training/round6/build_dataset.py
echo "== 2/7 split (same seed as round 6)"
[ -s "$D/build/split.npz" ] || "$P" training/round6/split_audit.py > "$D/work/split_audit.log"
echo "== 3/7 character CNN"
[ -s "$D/work/char_report.json" ] && [ -s "$D/work/char_scores.npy" ] && [ -s "$D/work/char_model.json" ] ||
  # shellcheck disable=SC2086  # CNN is a word list on purpose
  "$P" -u training/round8/train_char.py $CNN
echo "== 4/7 XGBoost candidates"
sh training/round8/train_queue8.sh
echo "== 5/7 selection (validation only)"
[ -s "$D/work/selection.json" ] || "$P" training/round8/select8.py
echo "== 6/7 export xgb-charstack-v1"
[ -s "$D/work/export/xgb-charstack-v1/manifest.json" ] || "$P" training/round8/export8.py "$D/work/export/xgb-charstack-v1" xgb-charstack-v1
echo "== 7/7 evaluation and release gate"
[ -s "$D/work/eval8.json" ] || "$P" training/round8/eval8.py "$D/work/export/xgb-charstack-v1" "$D/work/eval8.json"
"$P" training/round8/package8.py "${ROUND8_ZIP:-$D/round8-results.zip}"
