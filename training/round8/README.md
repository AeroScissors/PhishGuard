# Round 8: a character-level CNN stacked under XGBoost

Round 8 trains `xgb-charstack-v1` and compares it with the shipped `xgb-multisource-v1`. The target is a
held-out test F1 of at least 0.92 (v1: 0.855). **Nothing here promises that it will be reached.** If the release gate
below says FAIL, nothing ships and the report says so.

## What changes and why

- Round 6's best validation recall at a 1% false-warning rate was 0.806. Most misses are phishing addresses that are
  only a domain (PhiUSIIL phishing: 38% caught). Few of the 63 features say anything about such a link, but its
  letters do.
- **A character CNN reads the link text** (the host without its public suffix and without `www.`, then path and
  query; `detection/phishguard_detection/providers/char_model.py` defines the text, the tokenizer and the numpy
  forward pass the server runs). Embedding 32, three convolutions of width 3, 5 and 7 (128 filters each), max over
  positions, dense 384 > 128 > 1, dropout 0.3 before the last layer. Trained with PyTorch, stored as arrays in JSON.
- **Its score is a 64th XGBoost input** (`char_model_score`). On training rows it is an *out-of-fold* score
  (5-fold GroupKFold by registrable domain, each fold model trained for the best epoch found on the full model), so
  XGBoost never sees a score the CNN gave to a row it trained on. Validation, test and independent rows get the
  full model's score.
- **Round 7's change stays:** `tld_risk_score` is set to 0 in training, so the model cannot learn that a whole
  ending such as `.net` is risky. A grid half of the candidates also weights the two classes equally inside each
  top-level domain (`r8_bal_*`).
- **A new threshold rule:** the warning threshold is the best-F1 threshold among those whose shape-balanced
  validation false-warning rate is at most 2%; the block threshold is at 0.1%. The candidate with the highest
  validation F1 at its warning threshold is selected, and `selection.json` (with a hash of the validation
  probabilities) is written before any test or independent row is scored.
- **A control** (`ctl8_no_char`: the same 63 features and TLD change, no CNN score) can never be selected. It shows
  what the CNN adds.
- **No OpenPhish check.** The run that produced the result below also scored the OpenPhish feed. That check was then
  removed: OpenPhish's terms require prior written consent for product development, and none was given
  ([Day 1 notes](../day1/README.md)).
- Same frozen sources and seeds as rounds 6 and 7, so the split stays comparable. The sources are not downloaded
  again (their upstream files change); the Kaggle dataset carries them.

## Release gate (fixed before training)

The candidate passes only if all of these hold. Each model is judged at its own warning threshold, and v1's
numbers are recomputed in the same run (on the earlier run they were a false-warning rate of 2.14%, recall of 65.68%
and 4.60% on the Majestic home pages).

- (a) Held-out test F1 is at least 0.92 at its warning threshold.
- (b) On the round 6 independent sets, the false-warning rate is at most v1's and recall is at least v1's.
- (c) False warnings on the Majestic top-30,000 home pages are at most v1's.
- (d) False warnings on Majestic `.net` home pages are at most v1's.

Also reported: `.co` and `.info`, recall by source, both confusion matrices, and parity
checks (torch against numpy character scores on 2,000 validation texts, below 1e-4; batch path against the server's
per-URL path on 2,000 rows, below 1e-6). On FAIL nothing ships. Even on PASS the model ships next to v1 and starts
in monitoring-only mode.

## Files

| File | Purpose |
| --- | --- |
| `run_round8.sh` | the whole pipeline; skips steps whose output exists; `PYTHON`, `XGB_DEVICE`, `PG_SMOKE=1` |
| `train_char.py` | trains the CNN (full model, then out-of-fold), writes `char_model.json`, `char_scores.npy`, `char_report.json` |
| `train_queue8.sh`, `train_candidate8.py` | 12 XGBoost candidates (depth 8/10/12, learning rate 0.05/0.03, with and without `by_tld`) and the control |
| `select8.py` | selection on validation only, writes `selection.json` |
| `export8.py` | writes `xgb-charstack-v1/` (`model.json` bundle, `manifest.json`, `metrics.json`) and validates it with the server's loader |
| `eval8.py` | v1, candidate and rules on test and independent parts, the gate, writes `eval8.json` |
| `package8.py` | the results ZIP |
| `make_kaggle_dataset.py`, `round8_kaggle.ipynb` | the Kaggle upload and the notebook |

The dataset build is round 6's `build_dataset.py` with `PG_ROUND=round8`. It has two environment switches that are
off by default, so rounds 6 and 7 build exactly as before: `PG_CHAR_TEXT=1` adds the CNN's text to each row, and
`PG_SMOKE_ROWS=N` keeps N rows per source for a smoke run (`PG_WORKERS` sets the featurising processes).

## Run it on Kaggle

1. `python training/round8/make_kaggle_dataset.py` writes `dist/kaggle/PhishGuard-round8-kaggle.zip`.
2. Upload it as a **private** Kaggle dataset (it contains a PhishTank snapshot; PhishTank's terms apply).
3. Import `round8_kaggle.ipynb`, add the dataset as input, set the accelerator to a GPU and Internet to On, then
   Save Version > Save & Run All. Download `round8-results.zip` from the Output tab.

Expected time on a T4, rough: dataset build about 30 minutes (2.5 million URLs featurised on 4 cores), CNN 15 to 30
minutes, XGBoost candidates about 10 minutes, export and evaluation about 15 minutes; 1.5 to 2 hours in all. The
estimate is not measured on Kaggle.

## Run it locally

PyTorch is needed in addition to the project's `.venv`; the notebook's GPU is not.

```
sh training/round8/run_round8.sh                  # full run; hours on a CPU
PG_SMOKE=1 sh training/round8/run_round8.sh       # a few thousand rows per source, minutes, into data/round8-smoke/
```

A smoke run prints SMOKE and its gate result means nothing.

## Result (Kaggle, T4 x2)

**FAIL: nothing ships.** `xgb-multisource-v1` stays. Held-out test F1 was 0.916
(precision 96.2%, recall 87.4%, 1.90% false warnings), short of 0.92. On the
independent sets, recall was 75.1% against v1's 65.7%, but false warnings were
2.95% against v1's 2.13%. Checks (b2), (c) and (d) passed. Torch and the server's
numpy character model agreed within 1.4e-6, and the server's own scoring path
matched the batch scores exactly. The numbers are in the
[model card](../../docs/MODEL_CARD.md#round-8-candidate-not-shipped).
