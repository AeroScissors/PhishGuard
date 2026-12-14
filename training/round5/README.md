# Round 5 training scripts (xgb-multisource-v1)

The scripts that built the round-5 dataset, trained and compared the
candidate models, selected and exported `models/xgb-multisource-v1/`, and
evaluated it on independent data. They are kept as they were run, with the
absolute paths of the training machine. Run `sh relocate.sh REPO DATA WORK
[PYTHON]` first to point them at your own folders.

Nothing here visits a URL. Every source is read as URL text; the features come
from this repository's `phishguard_detection` package (feature schema 1.1.0),
so training and serving compute exactly the same values.

## Environment

Python 3.12 with `pip install -c deploy/backend/constraints.txt
"./detection[ml,xgboost]" pandas pyarrow huggingface_hub lightgbm`. CPU only.
The round-5 run used a 4-core, 16 GB machine; the largest candidates (random forest and extra trees with 16,384 leaves) peaked at about 3.6 GB, and gradient boosting took the longest fit, about 10 minutes.

## Order

| Step | Script | Writes |
|---|---|---|
| 1 | Download the sources listed below into `DATA/raw/` (`cc_sample.py`, `cc_home.py` read the Common Crawl URL index shards; `cc_probe.py` checks a shard) | `raw/` |
| 2 | `build_dataset.py` (uses `common5.py`): parse, put URLs in the extension's form, featurise, dedupe, drop conflicting labels, cap rows per site, reserve independent sets with no site in common | `build/rows.parquet`, `build/X.npy`, `build/build_audit.json` |
| 3 | `split_audit.py`: GroupShuffleSplit by registrable domain (seed 42), leakage and source-bias checks | `build/split.npz`, `build/split_audit.json` |
| 4 | `make_tld_table.py OUT.json`: top-level-domain risk table, fit on the training part only (the shipped copy is `detection/phishguard_detection/data/tld_risk.json`) | the JSON file named |
| 5 | `train_queue1.sh` to `train_queue3.sh` run `train_candidate.py` for each candidate | `WORK/runs/<run>/val.json`, `WORK/runs/results.jsonl` |
| 6 | `select_model.py`: highest validation recall at a 1% shape-balanced validation FPR among formats the server loads; thresholds from validation only; locks the choice | `WORK/selection.json` |
| 7 | `export_selected.py`: exports the selected booster (best rounds only) with manifest, verification samples and metrics | `WORK/export/xgb-multisource-v1/` |
| 8 | `independent_eval.py`: test split and independent sets, per source and per URL shape, baselines, parity, latency | `WORK/independent_eval.json` |
| 9 | `explain_validate.py`: explanation additivity, wording and direction checks | JSON on stdout |
| 10 | `report_tables.py`: the tables in the round-5 reports | Markdown on stdout |

Studies behind feature schema 1.1.0: `entropy.py` (hostname entropy bias),
`lso.py` (leave one source out), `importance.py`, `extra_features.py`,
`extra2.py`, `ngram_ceiling.py`, `ngram_vocab.py`, `tld_test.py`,
`refeaturize.py`.

`api_call.py` and `e2e_loop.sh` were used for the Docker install check and the
repeated browser test runs.

`train_candidate.py` keeps each fitted candidate as a local scratch pickle so
that `select_model.py`, `export_selected.py` and the studies can reuse it in the
same workspace. These files are written and read only by these scripts on the
training machine. Never ship them, and never load a pickle that someone else
gave you. The product never loads pickle: the shipped model is XGBoost's own
JSON, checked before it is read.

## Sources

| Source | Use | Licence |
|---|---|---|
| PhiUSIIL (Prasad and Chandra 2024, UCI 967), read from the `it4lia/PhiUSIIL_cleaned` mirror on Hugging Face | training pool | CC BY 4.0 |
| Phishing.Database `phishing-links-INACTIVE.txt` (GitHub, mitchellkrogza) | training pool, phishing | MIT |
| Phishing.Database `phishing-links-ACTIVE.txt` | independent set, phishing | MIT |
| `ealvaradob/phishing-dataset` `urls.json` (Hugging Face) | training pool | Apache-2.0 |
| Common Crawl CC-MAIN-2026-25 URL index via `open-index/ccrawl-urls` (Hugging Face), deep links and home pages; shards 0, 10, ... 290 for the pool, 5, 35, ... 275 for the independent set | training pool and independent set, legitimate | ODC-By 1.0 (Common Crawl terms of use) |
| PhishDestroy destroylist `content_active.json` (Hugging Face mirror) | independent set, phishing home pages | MIT |
| Links in the public-apis, free-programming-books, sindresorhus/awesome and cs-video-courses READMEs (GitHub) | independent set, legitimate | the lists' own licences |
| `pirocheto/phishing-url` (Hannousse and Yahiouche 2021) | audit only: every URL was already in another source | CC BY 4.0 |

The SHA-256 of every raw file used is in the round-5 release notes
(`RAW_DATA_SHA256SUMS.txt`).
