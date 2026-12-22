# Round 9 plan: character-model ensemble and a tighter warning threshold

This plan, and the release gate below, are fixed before any Round 9 training. Nothing
in it changes after results are seen.

## Amendment, 2026-12-22, before any Round 9 training

Check (e)'s fresh phishing set changes source. The Phishing.Database ACTIVE list
downloaded on 2026-12-22 was byte-identical to the frozen copy already in the
dataset (SHA-256 `be4a179b...`, 789,052 links), so it held no fresh links. The
fresh phishing set is instead PhishTank's verified online list, downloaded as
text on the day of the run from the endpoint Day 1 used. It keeps only links
whose registrable domain is not in the dataset, which includes the Day 1
PhishTank snapshot, and takes at most 50,000 of them by a fixed-seed sample. If
fewer than 500 links remain, the run stops before training. Nothing else in the
plan or the gate changes.

## Second amendment, 2026-12-22, before any Round 9 training

The minimum is 200 fresh phishing links, not 500. On 2026-12-22 at most 405 of
PhishTank's 41,159 listed links were on sites outside the Day 1 snapshot, so 500
could not be met. With about 400 links, each recall has a 95% range of about
plus or minus 5 points, so check (e) catches large regressions only. Each fresh
recall and false-warning rate is reported with its 95% Wilson range. Nothing
else changes.

## What Round 8 showed

[Round 8](../round8/README.md) failed its gate: test F1 0.916 (needs 0.92), and 2.95%
false warnings on the independent sets against v1's 2.13%. Its results show:

- **The character model is what helps.** Validation F1 is 0.917 with it and 0.863
  without it (the control).
- **XGBoost settings barely matter.** The top four candidates are within 0.0005
  F1. The TLD-balanced weights cost 0.3 to 0.5 points.
- **The character model stops improving after epoch 4 of 12**, with validation
  loss rising afterwards. It alone reached validation PR AUC 0.943. Training took
  under 7 minutes of GPU time, so there is room for more of it.
- **Its false warnings are on small sites' home pages.** On the independent sets
  it warned on 4.51% of Common Crawl home pages (v1: 1.52%) and 1.41% of deep
  links (v1: 0.86%). On popular sites it is better: 2.22% of the Majestic
  top-30,000 home pages (v1: 4.56%) and 1.96% of Majestic `.net` home pages
  (v1: 86.7%).
- **Its validation false-warning rate grew 1.5 times on independent data**
  (2.00% to 2.95%).

## Changes

1. **Character model ensemble.**
   - Three seeds of each of two configurations:
     - **A:** Round 8's: dropout 0.3, weight decay 0.01, a fixed learning rate of 2e-3.
     - **B:** the same with more regularisation: dropout 0.5, embedding dropout
       0.1, weight decay 0.05, learning rate 1e-3 with cosine decay.
   - Each seed is early-stopped on validation and gets its own out-of-fold
     scores, as in Round 8.
   - The configuration whose three-seed average has the higher validation PR AUC
     is used. The score is the sigmoid of the averaged logits.
   - The server needs a small change: a bundle `format_version` 2 holding 1 to 5
     character models with the same vocabulary. Version 1 files still load.
     Three models should take about 8 ms per link on this PC's CPU, three times
     the 2.6 ms measured for one.
2. **XGBoost:** the four best Round 8 settings only (depth 10 or 12, learning rate
   0.03 or 0.05), without TLD-balanced weights, plus the control without the
   character score.
3. **Warning threshold:** the best validation F1 among thresholds whose
   shape-balanced validation false-warning rate is at most **1.5%** (Round 8: 2%).
   This number was chosen after seeing Round 8's independent results, so the
   independent sets no longer give an untouched check of the threshold. Check (e)
   below adds sets no round has seen.
4. **Fresh check sets.** Each excludes every registrable domain already in the
   dataset:
   - legitimate: Majestic ranks 30,001 to 60,000 as home pages, from the frozen
     Majestic file;
   - phishing: Phishing.Database ACTIVE links downloaded on the day of the run,
     as text only. No listed address is opened.

The data, split, seeds and features are unchanged from Rounds 6 and 8.

## Release gate (fixed before training)

The candidate ships only if all of these hold, each model at its own warning
threshold:

- (a) held-out test F1 of at least 0.92;
- (b) on the Round 6 independent sets, a false-warning rate no higher than v1's
  and a recall no lower than v1's;
- (c) false warnings on the Majestic top-30,000 home pages no higher than v1's;
- (d) false warnings on the Majestic `.net` home pages no higher than v1's;
- (e) on the fresh sets, a recall no lower than v1's and a false-warning rate no
  higher than v1's.

On a pass, the candidate still ships in monitoring-only mode. On a fail, nothing
ships and the numbers go in the model card.

## Limits, stated in advance

- **The test part is reused.** It was scored once for Round 8 and will be scored
  once more. Round 9 is the last round judged on it. A later round needs a new
  test set built from fresh data, or its F1 says little.
- **Passing is not likely to be easy.** At 1.5% validation false warnings, (a)
  needs about the recall Round 8 had at 2%, so about 87.4% of phishing caught
  with a quarter fewer false warnings. An ensemble usually helps a little. It may
  not be enough.

## How to run

The sections below were added when the pipeline was built. Nothing above this line changed.

### Files

| File | Purpose |
| --- | --- |
| `run_round9.sh` | the whole pipeline; skips steps whose output exists; `PYTHON`, `XGB_DEVICE`, `PG_SMOKE=1` |
| `fetch9.py` | step 0: downloads PhishTank's verified online list as text (the Day 1 endpoint), stores its SHA-256, size and download time; stops the run if it fails |
| `build_fresh9.py` | the two fresh sets for check (e) (source `phishtank_today` for phishing); excludes every registrable domain in `rows.parquet`; stops a full run before training if fewer than 200 phishing links remain |
| `train_char.py` | 3 seeds of configurations A and B, picks one, out-of-fold scores for it, writes `char_models.json`, `char_scores.npy`, `char_report.json` |
| `train_queue9.sh` | 4 XGBoost candidates and the control, using round 8's `train_candidate8.py` |
| `select9.py`, `export9.py`, `eval9.py`, `package9.py` | selection (1.5% rule), export of `xgb-charstack-v2`, evaluation with gates (a) to (e), results ZIP |
| `make_kaggle_dataset.py`, `round9_kaggle.ipynb` | the Kaggle upload and the notebook |

Round 6 and round 8 files are used unchanged (`build_dataset.py`, `split_audit.py`, `common8.py`, `train_candidate8.py`, `rules8.py`).
The server's `providers/char_model.py` reads and writes the version 2 bundle.

### Kaggle

1. `python training/round9/make_kaggle_dataset.py` writes `dist/kaggle/PhishGuard-round9-kaggle.zip` and copies the notebook to `dist/kaggle/round9_kaggle.ipynb`.
2. Upload the ZIP as a **private** Kaggle dataset (it contains a PhishTank snapshot; PhishTank's terms apply).
3. Import `round9_kaggle.ipynb`, add the dataset as input, set the accelerator to a GPU and **Internet to On**, then Save Version > Save & Run All.
   Download `round9-results.zip` from the Output tab.

Step 0 downloads the PhishTank list first and stops the run with a clear error if that fails, or if fewer than 200 of its links are on domains
outside the Day 1 snapshot (a rough upper bound: the dataset holds those domains, so fewer than 200 can remain). After the dataset build,
step 3 applies the exact exclusion against `rows.parquet` and stops before any training if fewer than 200 links remain. The run needs Internet on.

Expected time on a T4, rough and not measured on Kaggle: dataset build 30 to 45 minutes on 4 CPU cores (GPU idle), fresh sets about 5 minutes,
character models 25 to 55 minutes (6 full models, then 15 fold models), XGBoost candidates about 5 minutes, export 2 minutes, evaluation 35 to
60 minutes (the server's numpy ensemble on about 600,000 links); 2 to 3 hours in all.

### Locally

PyTorch is needed in addition to the project's `.venv`. With `detection/` and `threat_intelligence/` on `PYTHONPATH` (or installed):

```
sh training/round9/run_round9.sh                  # full run; many hours on a CPU
PG_SMOKE=1 PG_WORKERS=4 sh training/round9/run_round9.sh   # a few thousand rows per source and 2,000 fresh links per set, about 5 minutes, into data/round9-smoke/
```

A smoke run prints SMOKE and its gate result means nothing. It still downloads the PhishTank list (a few MB, text); a smoke run only warns where a full run would stop.

## Result (Kaggle, GPU, started 2026-12-21 UTC)

**FAIL: nothing ships.** `xgb-multisource-v1` stays.

| Check | Result | Candidate | v1 or target |
| --- | --- | ---: | ---: |
| (a) test F1 | **FAIL** | 0.9174 | 0.92 |
| (b1) independent false warnings | **FAIL** | 2.78% | 2.13% |
| (b2) independent recall | pass | 76.1% | 65.7% |
| (c) Majestic top-30,000 false warnings | pass | 2.45% | 4.56% |
| (d) Majestic `.net` false warnings | pass | 2.09% | 86.7% |
| (e1) fresh phishing recall, 403 links | pass | 82.1% | 76.7% |
| (e2) fresh legitimate false warnings, 25,816 links | pass | 2.94% | 5.28% |

- Configuration B was chosen, by a validation PR AUC of 0.9481 against A's
  0.9478. `r9_d12_lr03` was selected, with a warning threshold of 0.850613.
- Against Round 8, test F1 moved from 0.916 to 0.917 and independent false
  warnings from 2.95% to 2.78%. The changes helped only slightly.
- The control without the character model reached a validation F1 of 0.849,
  against 0.918 with it.
- The 403 fresh phishing links sit on only 280 sites, so their 95% ranges
  (78.1% to 85.6%, v1 72.3% to 80.5%) are somewhat too narrow. They overlap.
- The server's own scoring matched the batch scores exactly, and its artifact
  checks passed.

As stated in the limits above, this was the last round judged on this test
part. The figures are also in the
[model card](../../docs/MODEL_CARD.md#round-9-candidate-not-shipped).
