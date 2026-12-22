#!/bin/sh
# Round 9, end to end: download today's PhishTank list (first, so a failure costs nothing), the frozen round 6 sources, the dataset (with the
# character model's text per row), the fresh check sets, the character-model ensemble, XGBoost candidates on X plus its score, selection on
# validation, export of xgb-charstack-v2, and the evaluation with the release gate. A step whose output already exists is skipped, so an
# interrupted run can be started again.
#   sh training/round9/run_round9.sh                       (from the repository root)
#   PYTHON=python XGB_DEVICE=cuda sh training/round9/run_round9.sh      (Kaggle with a GPU)
#   PG_SMOKE=1 sh training/round9/run_round9.sh            (a few thousand rows per source, minutes, into data/round9-smoke)
# Needs PyTorch, data/round6/raw and data/day1/{phishtank.csv.gz,majestic_million.csv}; the only download is PhishTank's verified online list
# (text, step 0). PYTHONPATH must hold detection/ and threat_intelligence/ unless they are installed.
set -eu
cd "$(dirname "$0")/../.."
P=${PYTHON:-.venv/Scripts/python.exe}
case "$P" in /*|?:*) ;; */*) P="$PWD/$P" ;; esac
export PYTHON="$P"
if [ "${PG_SMOKE:-0}" = 1 ]; then
  export PG_ROUND=round9-smoke PG_SMOKE=1 PG_SMOKE_ROWS=${PG_SMOKE_ROWS:-3000} PG_WORKERS=${PG_WORKERS:-4}
  CNN="--filters 32 --max-epochs 2 --folds 2"
  echo "== SMOKE RUN: $PG_SMOKE_ROWS rows per source, 2 epochs, 2 folds, 2,000 fresh links per set; its results mean nothing"
else
  export PG_ROUND=${PG_ROUND:-round9}
  CNN="--filters 128 --max-epochs 12 --folds 5"
fi
export PG_CHAR_TEXT=1
D=data/$PG_ROUND
mkdir -p "$D/build" "$D/work/runs" "$D/work/logs"
for f in data/day1/phishtank.csv.gz data/day1/majestic_million.csv data/round6/raw/hf/phiusiil_meta.parquet data/round6/raw/phdb/phishing-links-ACTIVE.txt \
         data/round6/raw/cc/cc_train_00000.parquet; do
  [ -s "$f" ] || { echo "missing frozen source $f (round 9 does not download sources; see training/round9/README.md)" >&2; exit 1; }
done

echo "== 0/9 PhishTank list for the fresh phishing set (text download; the run stops here if it fails)"
"$P" training/round9/fetch9.py
echo "== 1/9 dataset (round 6 code and seeds, today's features, character text per row)"
[ -s "$D/build/build_audit.json" ] && [ -s "$D/build/rows.parquet" ] && [ -s "$D/build/X.npy" ] ||
  "$P" -X faulthandler -u training/round6/build_dataset.py
echo "== 2/9 split (same seed as round 6)"
[ -s "$D/build/split.npz" ] || "$P" training/round6/split_audit.py > "$D/work/split_audit.log"
echo "== 3/9 fresh check sets (domains outside the dataset)"
"$P" training/round9/build_fresh9.py
echo "== 4/9 character-model ensemble"
[ -s "$D/work/char_report.json" ] && [ -s "$D/work/char_scores.npy" ] && [ -s "$D/work/char_models.json" ] ||
  # shellcheck disable=SC2086  # CNN is a word list on purpose
  "$P" -u training/round9/train_char.py $CNN
echo "== 5/9 XGBoost candidates"
sh training/round9/train_queue9.sh
echo "== 6/9 selection (validation only)"
[ -s "$D/work/selection.json" ] || "$P" training/round9/select9.py
echo "== 7/9 export xgb-charstack-v2"
[ -s "$D/work/export/xgb-charstack-v2/manifest.json" ] || "$P" training/round9/export9.py "$D/work/export/xgb-charstack-v2" xgb-charstack-v2
echo "== 8/9 evaluation and release gate"
[ -s "$D/work/eval9.json" ] || "$P" training/round9/eval9.py "$D/work/export/xgb-charstack-v2" "$D/work/eval9.json"
echo "== 9/9 results ZIP"
"$P" training/round9/package9.py "${ROUND9_ZIP:-$D/round9-results.zip}"
