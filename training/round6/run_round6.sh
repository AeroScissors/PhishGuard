#!/bin/sh
# Round 6, end to end: download the sources, build the dataset, fit the TLD table,
# train, select, export xgb-multisource-v2 and compare it with v1. A step whose output
# already exists is skipped, so an interrupted run can be started again.
#   sh training/round6/run_round6.sh            (from the repository root)
#   PYTHON=python XGB_DEVICE=cuda sh ...        (Colab with a GPU)
# Needs data/day1/phishtank.csv.gz and data/day1/majestic_million.csv (training/day1/README.md).
set -eu
cd "$(dirname "$0")/../.."
P=${PYTHON:-.venv/Scripts/python.exe}
case "$P" in /*) ;; */*) P="$PWD/$P" ;; esac  # the steps below run from training/round6
D=data/round6
mkdir -p "$D/raw/hf" "$D/raw/phdb" "$D/raw/gh" "$D/raw/cc" "$D/work/runs"
for f in data/day1/phishtank.csv.gz data/day1/majestic_million.csv; do
  [ -s "$f" ] || { echo "missing $f (see training/day1/README.md)" >&2; exit 1; }
done

get() {
  [ -s "$1" ] && return
  curl -sS --fail --location --proto '=https' --max-time 900 -o "$1.part" "$2" && mv "$1.part" "$1"
}
H=https://huggingface.co/datasets
G=https://raw.githubusercontent.com
echo "== 1/8 sources"
get "$D/raw/hf/phiusiil_meta.parquet" "$H/it4lia/PhiUSIIL_cleaned/resolve/main/phiusiil_clean_metadata.parquet"
get "$D/raw/hf/ealvaradob_urls.json" "$H/ealvaradob/phishing-dataset/resolve/main/urls.json"
get "$D/raw/hf/pirocheto_train.parquet" "$H/pirocheto/phishing-url/resolve/main/data/train.parquet"
get "$D/raw/hf/pirocheto_test.parquet" "$H/pirocheto/phishing-url/resolve/main/data/test.parquet"
get "$D/raw/hf/destroy_content_active.json" "$H/phishdestroy/destroylist/resolve/main/content_active.json"
get "$D/raw/hf/destroy_active_domains.json" "$H/phishdestroy/destroylist/resolve/main/dns/active_domains.json"
for f in phishing-links-ACTIVE.txt phishing-links-INACTIVE.txt phishing-domains-ACTIVE.txt; do
  get "$D/raw/phdb/$f" "$G/mitchellkrogza/Phishing.Database/master/$f"
done
get "$D/raw/gh/public-apis.md" "$G/public-apis/public-apis/master/README.md"
get "$D/raw/gh/free-programming-books.md" "$G/EbookFoundation/free-programming-books/main/README.md"
get "$D/raw/gh/awesome.md" "$G/sindresorhus/awesome/main/readme.md"
get "$D/raw/gh/cs-video-courses.md" "$G/Developer-Y/cs-video-courses/master/README.md"

echo "== 2/8 Common Crawl URL index (about 138 MB read per shard, 40 shards)"
$P training/round6/cc_both.py "$D/raw/cc" train "$(seq -s, 0 10 290)"
$P training/round6/cc_both.py "$D/raw/cc" independent "$(seq -s, 5 30 275)"
[ "${1:-}" = sources ] && exit 0  # "run_round6.sh sources": downloads only (round 7 reuses them)

echo "== 3/8 dataset"
[ -s "$D/build/build_audit.json" ] && [ -s "$D/build/rows.parquet" ] && [ -s "$D/build/X.npy" ] ||
  (cd training/round6 && "$P" -X faulthandler -u build_dataset.py)
echo "== 4/8 split"
[ -s "$D/build/split.npz" ] || (cd training/round6 && "$P" split_audit.py > ../../$D/work/split_audit.log)
echo "== 5/8 TLD table (writes the package's data/tld_abuse.json and the column in X.npy)"
(cd training/round6 && "$P" make_tld_abuse_table.py ../../detection/phishguard_detection/data/tld_abuse.json)
cp detection/phishguard_detection/data/tld_abuse.json "$D/work/tld_abuse.json"
echo "== 6/8 training"
PYTHON="$P" sh training/round6/train_queue6.sh
echo "== 7/8 selection and export"
(cd training/round6 && "$P" select_model.py && "$P" export_selected.py "../../$D/work/export/xgb-multisource-v2" xgb-multisource-v2)
echo "== 8/8 v1 vs v2"
(cd training/round6 && "$P" eval6.py "../../$D/work/export/xgb-multisource-v2" "../../$D/work/eval6.json")
