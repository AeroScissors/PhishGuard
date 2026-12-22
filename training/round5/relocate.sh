#!/bin/sh
# Rewrites the absolute paths these scripts were run with to your own folders.
# Usage: sh relocate.sh REPO_DIR DATA_DIR WORK_DIR [PYTHON]
#   REPO_DIR  this repository (detection package, models/, ml_training_kit/)
#   DATA_DIR  where raw/ and build/ live (raw/ holds the downloaded sources)
#   WORK_DIR  where runs/, logs/, export/ and the result JSON files go
#   PYTHON    the training environment's python (default: python3)
set -eu
[ $# -ge 3 ] || { echo "usage: sh relocate.sh REPO_DIR DATA_DIR WORK_DIR [PYTHON]" >&2; exit 2; }
repo=$1 data=$2 work=$3 py=${4:-python3}
here=$(cd "$(dirname "$0")" && pwd)
for f in "$here"/*.py "$here"/*.sh; do
  [ "$(basename "$f")" = relocate.sh ] && continue
  sed -i.bak \
    -e "s#/home/trainer/mlenv/bin/python#$py#g" \
    -e "s#/home/trainer/testenv/bin/python#$py#g" \
    -e "s#/home/trainer/phishguard#$repo#g" \
    -e "s#/home/trainer/data#$data#g" \
    -e "s#/home/trainer/work/scripts#$here#g" \
    -e "s#/home/trainer/work#$work#g" "$f"
  rm -f "$f.bak"
done
mkdir -p "$work/runs" "$work/logs" "$work/export" "$data/build"
echo "Paths rewritten in $here"
