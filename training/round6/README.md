# Round 6 Colab training

Round 6 compares the shipped XGBoost v1 model with a candidate using feature
schema 1.2.0 (64 features). The candidate replaces the old learned TLD risk
feature with a smoothed ratio based on distinct phishing and popular domains.
Training and dataset preparation run on a Colab GPU runtime. The inputs are
URL text. The pipeline does not open the listed websites.

v2 failed the release gate below, so schema 1.2.0 and `tld_abuse_score` were
removed from the product afterwards; the server is on schema 1.1.0 again.
These scripts are kept as a record of the run. Rerunning them needs that
feature added back to `detection/phishguard_detection`.

## Colab setup

The [official Colab CLI](https://github.com/googlecolab/google-colab-cli) runs
on Linux and macOS. On a supported host with the CLI installed, check
`colab new --help`, `colab drivemount --help`, and `colab ssh --help`
before running the commands below.

Put the working-tree ZIP, including the two unchanged Day 1 snapshots, in
`MyDrive/PhishGuard-round6/PhishGuard-round6.zip`. Use the same Google account
for Colab and Drive. Keep the archive private.

```sh
colab new -s phishguard-round6 --gpu T4
colab drivemount -s phishguard-round6 /content/drive
colab ssh -s phishguard-round6
```

If a Drive mount needs browser confirmation, open the existing session using
`colab url -s phishguard-round6`. In a Colab notebook connected to that
runtime, run `from google.colab import drive; drive.mount("/content/drive")`.
Click **Connect to Google Drive**, select the account with the project folder,
and click **Allow**. Use only the project folder after mounting.

Run the following in the **remote Colab shell**. An isolated Python environment
keeps the GPU XGBoost package separate from the server CPU package.

```sh
set -eu
nvidia-smi
PROJECT=/content/PhishGuard
DRIVE_PROJECT=/content/drive/MyDrive/PhishGuard-round6
test -s "$DRIVE_PROJECT/PhishGuard-round6.zip"
mkdir -p "$PROJECT" "$DRIVE_PROJECT/round6"
unzip -o "$DRIVE_PROJECT/PhishGuard-round6.zip" -d "$PROJECT"
cd "$PROJECT"
ln -sfn "$DRIVE_PROJECT/round6" data/round6
python -m venv /content/phishguard-round6-venv
. /content/phishguard-round6-venv/bin/activate
python -m pip install -c deploy/backend/constraints.txt -e './detection[ml]' -e ./threat_intelligence pandas pyarrow huggingface_hub
python -m pip install 'xgboost==3.4.1'
PYTHON=python XGB_DEVICE=cuda sh training/round6/run_round6.sh
```

The dataset step runs in the foreground with fault reporting enabled. The
candidate queue runs one job at a time and checks each run's outputs before
skipping it on restart. Restart the command from the same Drive workspace only
when the source files, feature code, and candidate settings match. Use a fresh
workspace under the same Drive folder if any of these change.

## Data sources

| Source | Use |
| --- | --- |
| [Day 1 PhishTank snapshot](https://phishtank.org/developer_info.php) | Verified phishing URLs in the training pool |
| [Majestic Million](https://majestic.com/reports/majestic-million/) by Majestic, CC BY 3.0 | Top 30,000 as HTTPS home-page evaluation inputs. Lower-ranked domains supply the popular side of the TLD table. |
| [Common Crawl CC-MAIN-2026-25 URL index mirror](https://huggingface.co/datasets/open-index/ccrawl-urls) | Home pages and deep links. Separate shard selections for pool and independent evaluation. |
| [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), CC BY 4.0, and [ealvaradob/phishing-dataset](https://huggingface.co/datasets/ealvaradob/phishing-dataset) | Labelled URL text in the training pool |
| [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) | Inactive links in the pool, active links in the independent set |
| [PhishDestroy](https://huggingface.co/datasets/phishdestroy/destroylist) and [pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url) | Additional independent candidates after overlap filtering |
| Curated links from public-apis, free-programming-books, awesome and cs-video-courses | Additional legitimate independent candidates |

The independent set excludes registrable domains present in the Round 6 pool.
The Majestic slice can contain fewer than 30,000 retained rows after filtering.
Its labels are based on popularity. Some independent domains may have appeared
in the older v1 training data. Both models are scored on the same retained
independent rows.

## Results and release gate

The December 17, 2026 Colab GPU run completed all eight stages and exited
with code 0. Dataset preparation loaded 2,532,800 rows before filtering,
with about 42 minutes spent extracting features. The resulting pool
contained 737,811 URLs. The independent comparison used the same 389,032
URLs for both models, including 284,939 phishing URLs and 104,093 likely
legitimate URLs. The batch-to-provider and feature parity checks both
reported a maximum absolute difference of 0.

| Independent metric | Shipped v1 | Candidate v2 |
| --- | ---: | ---: |
| Phishing recall at the same 0.9991% false-warning rate | 57.92% | 49.67% |
| Phishing recall at each model's suggested warning threshold | 65.68% | 70.70% |
| False-warning rate at each model's suggested warning threshold | 2.14% | 4.52% |
| Majestic false-warning rate (22,275 retained home pages) | 4.60% | 9.24% |
| Majestic .net false-warning rate (716 home pages) | 86.87% | 83.38% |
| Majestic .app false-warning rate (21 home pages) | 95.24% | 19.05% |

**Release decision: keep v1.** V2 lost 8.24 percentage points of recall at the
matched false-warning rate, and its overall Majestic false-warning rate more
than doubled. The .app subset improved and contains only 21 examples.

On validation, at the 1% shape-balanced false-warning budget, the depth-12
control with the old TLD feature reached 75.22% recall. The corresponding
candidate with the new TLD feature reached 80.46%, and the control with both
features reached 80.56%. The selected candidate reached 80.57% using a lower
learning rate. These comparisons use the same Round 6 split and do not
isolate the effect of changing the dataset from Round 5. The validation gains
did not carry over to the matched-rate independent comparison.

After the run, retain these paths under the Drive project's `round6/` directory.

- `build/build_audit.json`
- `work/runs/results.jsonl`
- `work/selection.json`
- `work/eval6.json`
- `work/tld_abuse.json`
- `work/export/xgb-multisource-v2/`

Use the independent comparison for the release decision. Check the measured
false-warning rate alongside recall at the 1% budget, since tied scores can
make the achievable rate lower. Compare the Majestic slice and its .net and
.app counts at each model's suggested warning threshold. Review the
validation controls before attributing a change to the new TLD feature. Ship
v2 only with higher independent recall at the matched false-warning budget
and fewer popular-site warnings. Keep v1 bundled and start any new default
model in monitoring mode.
