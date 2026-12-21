# Round 7 Colab training: no per-TLD score

Round 7 trains `xgb-multisource-v3`, a candidate that does not use a per-TLD score,
and compares it with the shipped v1. It reuses the round 6 scripts and sources
([../round6/README.md](../round6/README.md)); only the settings below differ.

## Why

The shipped v1 warns on 85% of the 929 popular `.net` home pages in the Majestic
top 30,000, and on 99% of the 70 `.info` ones. Round 6's v2 replaced the TLD
score with another one and kept the problem (83% of `.net`), and it also warned
on 51% of the 146 popular `.co` sites. A per-feature breakdown of the scores
(XGBoost `pred_contribs`) shows why: in both models the TLD score adds +2.6 to
+4.5 log-odds to these sites, while no other feature adds more than +0.5. A
tree can single out an ending from any per-TLD number, so the model learns
"`.net` is risky" from how the training sites were sampled.

The validation split cannot show this. In round 6, v1 warned on 7% of
legitimate `.net` URLs in the pool's test part, but on 85% in the independent
sets. Only the independent comparison below can catch it.

## What changes from round 6

- **Features are recomputed** with today's server code: schema 1.1.0 (63
  features) and the brand-list fixes made after round 6 ran. Training and
  serving use the same features, and the evaluation checks that.
- **Same sources, and the same sampling and split seeds** as round 6. The raw
  files come from `data/round6/raw`; only missing files are downloaded.
- **Candidates (`r7_`) set `tld_risk_score` to 0 in training**, so the model
  never splits on it and ignores its served value. Half of them (`r7_bal_`)
  also weight phishing and legitimate URLs equally inside each top-level domain
  (each scale factor capped at 20x), so the ending carries no label prior. The
  `tld_is_high_abuse` flag (a fixed list of cheap endings such as `.top` and
  `.xyz`) stays, and it cannot single out `.net`, `.co` or `.info`.
- **A control (`ctl7_with_tld`)** keeps the TLD score, to show what dropping it
  costs on validation. It can never be selected.
- The candidate with the highest validation recall at a 1% false-warning rate
  is selected before any test or independent data is scored, as in round 6.

## Release gate (fixed before training)

`eval6.py` prints `PASS` only if, on the independent sets, v3 meets all of:

1. Higher phishing recall than v1 at the matched 1% false-warning rate.
2. Fewer false warnings than v1 on the Majestic top-30,000 home pages, at each
   model's suggested warning threshold.
3. False warnings on under 10% of the Majestic `.net`, `.co` and `.info` home
   pages (each ending checked when at least 20 rows remain).

Even on `PASS`, v3 ships next to v1 and starts in monitoring-only mode.

## Colab run

The run needs a ZIP containing `detection/`, `threat_intelligence/`,
`ml_training_kit/`, `training/round6/`, `training/round7/`,
`models/xgb-multisource-v1/`, `deploy/backend/constraints.txt`,
`data/day1/phishtank.csv.gz` and `data/day1/majestic_million.csv`, saved as
`MyDrive/PhishGuard-round6/PhishGuard-round7.zip` next to round 6's `round6/`
folder. Keep it private.

**With the notebook (easiest):** in Colab, choose File → Upload notebook and
pick [round7_colab.ipynb](round7_colab.ipynb). Choose Runtime → Change runtime
type → T4 GPU if you have GPU time left, otherwise CPU, then Runtime → Run all.
The notebook uses a GPU when the runtime has one. If the ZIP is not on Drive yet, the
notebook asks you to pick it from your computer. Its last cell downloads
`round7-results.zip`.

**With the Colab CLI:** start the session and mount Drive as in the round 6
README, then run the following in the remote Colab shell:

```sh
set -eu
nvidia-smi
PROJECT=/content/PhishGuard
DRIVE_PROJECT=/content/drive/MyDrive/PhishGuard-round6
test -s "$DRIVE_PROJECT/PhishGuard-round7.zip"
rm -rf "$PROJECT"
mkdir -p "$PROJECT" "$DRIVE_PROJECT/round6" "$DRIVE_PROJECT/round7"
unzip -q "$DRIVE_PROJECT/PhishGuard-round7.zip" -d "$PROJECT"
cd "$PROJECT"
mkdir -p data
ln -sfn "$DRIVE_PROJECT/round6" data/round6
ln -sfn "$DRIVE_PROJECT/round7" data/round7
python -m pip install -q virtualenv  # Colab's Python has no ensurepip, so the built-in venv module cannot add pip
python -m virtualenv -q /content/phishguard-round7-venv
. /content/phishguard-round7-venv/bin/activate
python -m pip install -c deploy/backend/constraints.txt -e './detection[ml]' -e ./threat_intelligence pandas pyarrow huggingface_hub
python -m pip install 'xgboost==3.4.1'
PYTHON=python XGB_DEVICE=cuda sh training/round7/run_round7.sh 2>&1 | tee "$DRIVE_PROJECT/round7/colab-round7.log"
```

Expect about an hour, or about 1.5 hours without a GPU: only training uses it. In round 6, extracting features for the 2.5 million
loaded URLs took 42 minutes, each training run about 20 seconds, and the
evaluation scores about 540,000 URLs with the rules as well as the models. An
interrupted run can be started again with the same command: finished steps are
skipped. Use a fresh `round7/` folder if the code or sources change.

Keep these files from `MyDrive/PhishGuard-round6/round7/`:

- `colab-round7.log`
- `build/build_audit.json`, `build/split_audit.json`
- `work/runs/results.jsonl`, `work/selection.json`, `work/eval7.json`
- `work/export/xgb-multisource-v3/` (`model.json`, `manifest.json`, `metrics.json`)

The `scratch_model.pkl` files are this run's own training scratch. Do not load
pickle files you did not create.
