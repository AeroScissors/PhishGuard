# ML training handover

This document is for the developer who trains PhishGuard's models. It
explains what the server expects, how to produce training data that matches
what the server sees, how to train and evaluate on a Kaggle CPU notebook, and
how an administrator registers, activates and rolls back the model.

The exact rules a model must meet are in
[MODEL_INTEGRATION_SPEC.md](MODEL_INTEGRATION_SPEC.md). This document explains
them and the reasons behind them.

## 1. Where things stand

- While no model is active, every verdict comes from heuristic rules. The
  console, the API and every verdict say
  **"Trained model off — heuristic rules decide."** and report the score as
  `heuristic_score`, which is not a probability.
- PhishGuard ships one model trained with this kit, `lr-baseline-v1` (logistic
  regression on PhiUSIIL). It is registered at start-up and not active, because
  on independent data it warns on nearly every legitimate link with a path or
  query. Section 4 explains why, and section 8 says how to catch this before
  handover.
- The server loads three model formats: scikit-learn linear models saved with
  skops, scikit-learn tree models in PhishGuard's tree format, and XGBoost's own
  JSON format. Once an administrator activates a model that passes validation,
  verdicts report `detection_mode: "trained_model"` and
  `score_type: "model_probability"`.
- This kit was built from the server's code (see `KIT_MANIFEST.json` for the
  commit). Nothing in it has been trained or measured. The only model-shaped
  file it can make is the toolchain test fixture from
  `scripts/make_test_fixture.py`, which predicts the same value for every URL.

## 2. How a URL becomes a verdict

1. A user clicks a link or types an address. The browser extension takes the
   browser's own parsed form of the address, removes the `#fragment` and any
   `user:password@`, and, for known redirect wrappers (search-result
   `/url?q=...` links, Outlook SafeLinks and similar), checks the destination
   rather than the wrapper.
2. The extension sends that address to the server (`POST /api/v1/check`).
3. The server parses the address as text and computes the 63 features of
   schema 1.0.0. Nothing is fetched: no DNS, WHOIS, page content or
   certificate data.
4. The active provider scores the feature vector. With a model active this is
   the model's phishing probability × 100. The model replaces the heuristic
   rules; the two scores are not combined.
5. Policy is applied on top of the score: administrator allow and block rules
   and threat-feed matches always win over the model.
6. The risk level is set by the console's model thresholds (suspicious at 50,
   high at 80 by default) and the policy decides whether to allow, warn or block.

Your model only answers step 4: how likely these 63 numbers are to come from a
phishing URL.

## 3. Features

The schema is in `feature_schema.json` and, with descriptions, in
`MODEL_INTEGRATION_SPEC.md`. In short:

- 63 values (feature schema 1.1.0), always in the same order, always present. There are no missing
  values.
- Integers and booleans are passed as floats (`true` = 1.0, `false` = 0.0).
- `brand_lookalike_distance` is 10 when no brand is close, so larger means
  "less like a brand" but the scale stops at 10. Trees handle this well.
- Several features are counts or lengths with long tails (`url_length`,
  `query_length`, `digit_count`). Trees need no scaling. A linear model would,
  but see section 7 on why a scaler inside a Pipeline loses explanations.
- The brand list (`phishguard_detection/data/brands.json`) and the keyword
  lists are part of the schema. Do not change them in the kit: a change would
  give your model different values from the server's.

### Use the kit's extractor, always

`phishguard_detection/` contains the server's own files, copied byte for byte.
`scripts/check_parity.py` checks the copies against their recorded checksums
and recomputes the feature vectors the server produced for 41 sample URLs when
the kit was built. Run it in every new environment, before featurising
anything. A failure almost always means a different `tldextract` or `idna`
version, which changes how domains are split.

Do not reimplement the features in pandas or another language. Small
differences (how a port, a trailing dot or an encoded character is handled)
are invisible in training metrics and show up as wrong verdicts in production.

### Featurise the address the extension sends

The server computes features on the address the extension sends, not on the
raw URL in your dataset. `scripts/featurize.py` converts each URL to that form
first (`scripts/_common.py`, `serving_form`):

- the fragment (`#...`) is removed;
- `user:password@` is removed, so **`has_credentials` is always 0 for checks
  made by the extension**;
- scheme and host are lower-cased, international hosts are written in
  punycode, a default port (80 for http, 443 for https) is dropped, and an
  empty path becomes `/`.

If you featurise raw URLs instead (`--raw`), your model will learn from
`has_credentials` and from fragment length, and neither is visible at serving
time. `serving_form` does not copy every detail of the browser's URL parser
(for example how it percent-encodes spaces or unusual characters), so a small
number of URLs may still differ slightly. That is acceptable; reimplementing
the browser's parser is not worth the risk.

Two more serving effects to keep in mind:

- Redirect wrappers are unwrapped by the extension. A dataset full of
  `https://www.google.com/url?q=...` or SafeLinks URLs teaches the model about
  wrappers the server rarely sees. Unwrap them in your data, or drop them.
- Calls to `POST /api/v1/check` from other clients (scripts, integrations)
  send whatever URL they like, so a few production checks will have
  credentials or fragments. They are a small minority.

## 4. Training data

PhishGuard does not provide a labelled corpus. You need one whose licence
allows training a commercial product's model, and you must record its origin
in the manifest.

Input format for `scripts/featurize.py`: a CSV with columns `url,label`, where
`1` = phishing and `0` = legitimate, and optionally `source`. See
`examples/example_training_input.csv` (24 synthetic rows on reserved domains,
for format only).

```bash
python scripts/featurize.py urls.csv features.csv --source kaggle-2026
```

Output: `label`, `registrable_domain`, `source`, then the 63 features in order.
`registrable_domain` and `source` are not features. The split keeps all URLs of
one site on the same side, and the reports break results down by `source`.
`--source` names every row; without it the input's `source` column is used,
then the file name. Combine several featurised files with `pandas.concat` or by
appending the CSVs (same header).

**Missing schemes.** Some public corpora store `example.com/login` without
`http://` or `https://`. By default (`--missing-scheme skip`) such rows are
left out, and `featurize.py` prints how many were skipped per label. If the
share differs by more than 20 points between labels it warns you: inventing a
scheme for those rows would make `uses_https` and the length features describe
how the corpus was stored rather than the URL. `--missing-scheme https` or
`http` assumes a scheme instead; record that in the methodology if you use it.

Things that make or break a URL model:

- **Legitimate URLs must look like real traffic**, not just home pages. If all
  legitimate examples are `https://site.com/` and all phishing examples have
  long paths, the model learns "long path = phishing" and warns on every deep
  link in a SaaS app. Include login pages, webmail, document links, shop
  checkouts, links with tracking parameters, and URL shorteners used
  legitimately.
- **This has happened twice.** `lr-baseline-v1` was trained on PhiUSIIL, where
  legitimate URLs are home pages; on independent legitimate links it warned on
  every one with a path or query. `lr-multisource-v2` removed the path, query
  and length features to avoid that, and lost most of its recall (42-48% on an
  independent phishing list at 0.5). The details are in the round 4 evaluation
  notes. The better fix is in the data: legitimate deep links from more than
  one source.
- **Run `scripts/audit_dataset.py features.csv` before training.** It reports,
  per source and label, how many rows are home pages, how many use https, and
  how well each feature alone separates the labels (ROC AUC). It warns when a
  source has one label only, when URL shape or https share differs by more than
  0.5 between labels, when one feature alone separates a source almost
  perfectly, and when legitimate deep links come almost entirely from one
  source. Each of these is a shortcut the model will learn.
- **Deduplicate** by exact URL, and cap URLs per registrable domain
  (`train_example.py --per-domain-cap N`) so a few large sites do not dominate.
- **Time matters.** Phishing changes quickly. Prefer recent data and test on
  newer data than you train on.
- **Do not visit the URLs.** The features are text-only and the kit never
  fetches anything. Live phishing pages can be harmful to open.

### PhishGuard's own exports

An administrator can export what PhishGuard has learned in operation (console:
**Retraining → Prepare dataset**, or `phishguard export-dataset` in the backend
container). The file has columns `sample_id, source, label` and the 63
features, plus a `.json` file with the schema version and counts.

- It contains only administrator-approved false-positive reports (label 0) and
  false-negative reports (label 1). Pending and rejected reports are never
  included.
- Feedback rows use the feature vector stored when the URL was checked, so they
  are already in serving form.
- Optional threat-feed rows (label 1) are computed from the **sanitised** feed
  URL, with query values replaced by `[redacted]`. Their query-related
  features (`url_length`, `query_length`, `digit_count`, `url_entropy`,
  `percent_encoded_count` and others) differ from what the server would compute
  on the full URL. Give them a low weight or leave them out.
- There is no `registrable_domain` column, so `train_example.py` falls back to a
  stratified random split for these files.

These exports are small and biased: they are corrections, not a sample of
traffic. Use them to add hard cases to an external corpus, not on their own.

## 5. Training on a Kaggle CPU notebook

`notebooks/kaggle_training_template.ipynb` runs the steps below. A Kaggle CPU
session has enough memory and time for XGBoost or a random forest on a few
hundred thousand URLs.

1. Upload `ML_TRAINING_KIT.zip` as a Kaggle dataset, and your labelled CSV as a
   second dataset (or add a public dataset whose licence you have checked).
2. Start a notebook with both datasets attached. Internet access must be on for
   `pip install`.
3. In the notebook: copy the kit to `/kaggle/working/ML_TRAINING_KIT`,
   `pip install -r requirements.txt`, then **restart the kernel** if pip
   replaced scikit-learn, numpy or xgboost (Kaggle images ship other versions,
   and an already-imported old version stays in memory).
4. Run `check_parity.py`. Stop if it fails.
5. Featurise, audit, train, write the manifest, verify, and download the model
   directory as a ZIP from the notebook's output.

Why the versions are pinned: the server runs scikit-learn 1.10.0, skops 0.16.0
and xgboost-cpu 3.4.1 (see `KIT_MANIFEST.json`). The verification samples in
the manifest must reproduce on the server to within 0.000001, so train with the
pinned versions. `xgboost-cpu` has wheels for Linux (x86-64, ARM64) and
Windows; on macOS install `xgboost==3.4.1` instead.

## 6. Training

`scripts/train_example.py` is a working example, not a recommendation.

```bash
python scripts/train_example.py features.csv out/xgb-2027-01 --algorithm xgboost
```

- It reads the featurised CSV into a plain float64 numpy array, the way the
  server calls the model.
- It splits by registrable domain into **train**, **validation** and **test**
  (`--val-size`, `--test-size`, both 0.2 by default), so no site appears in two
  parts.
- It fits one of `xgboost` (default), `random_forest`, `extra_trees`,
  `gradient_boosting` or `logistic_regression`. `--n-estimators` and
  `--max-depth` override the defaults, which are the same as the server's
  `phishguard retrain`.
- It picks thresholds on the **validation** part only:
  - the decision threshold is the score with the best F1, unless you pass
    `--threshold`;
  - the recommended suspicious and high thresholds are the lowest scores whose
    validation false-positive rate is at most `--suspicious-fpr` (0.05) and
    `--high-fpr` (0.01).
  Each threshold is placed halfway between two observed scores, so it does not
  sit on one training example.
- It then scores the **test** part once, at those thresholds, overall, by
  `source` and by URL shape (home page or deep link). Those are the numbers
  that go into the manifest.
- It saves the model in the format the server needs (`model.json` for tree
  models and XGBoost, `model.skops` for logistic regression) and writes
  `verification_samples.json` (25 test rows and the model's probability for
  each) and `metrics.json`.
- `--per-domain-cap N` keeps at most N rows per site and label.
  `--disable-features a,b` sets those features to 0 for training (they are
  still computed at serving time, and the model learns to ignore them).
- It refuses to run on fewer than 2,000 rows unless `--allow-small` is given,
  and `--dry-run` shows the split and the data summary without fitting.

To see what a group of features contributes, run
`scripts/ablation.py features.csv --algorithm xgboost`. It trains once with
all features and once with each group disabled (length, scheme, shape, host,
brand, keywords, and the 14 features `lr-multisource-v2` disabled), and reports
validation results only, so you can decide without touching the test part.
Add your own groups with `--extra-group NAME=feature1,feature2`.

Choose hyper-parameters on the validation part, never on the test part.

## 7. Explainability

Every verdict shows up to six reasons on the warning page and in the console.
With a model active, they come from the model, and every supported format
gives reasons for that specific link:

| Model | Saved as | `explanation_method` | What it is |
|---|---|---|---|
| `LogisticRegression` and other linear models | `model.skops` | `linear_contribution` | coefficient × raw feature value, in log-odds |
| Random forest, extra trees, decision tree | `model.json` (PhishGuard tree format) | `tree_path_contribution` | how much each split on this link's path changed the phishing probability, credited to that split's feature |
| scikit-learn gradient boosting | `model.json` (PhishGuard tree format) | `tree_path_contribution` | the same, in log-odds |
| XGBoost | `model.json` (XGBoost's own JSON) | `tree_shap` | XGBoost's exact SHAP values, in log-odds |

In every case the contributions plus a bias equal the model's output for that
link. Path contributions are not SHAP values; they are cheap and exact for the
model but can split credit unevenly between features that work together. If you
need SHAP, use XGBoost.

Why tree models are not saved with skops: skops 0.16 refuses scikit-learn's
internal tree object under its default trusted types, and PhishGuard does not
widen that list. The PhishGuard tree format holds only numbers (children, split
feature, threshold, leaf value), so loading it cannot run code.
`HistGradientBoostingClassifier` is not supported; use XGBoost.

A linear model is explained as coefficient × **raw** value. If you scale
features, scale them inside the model's own weights rather than with a
`StandardScaler` in a Pipeline, because the server reads `coef_` from the model
itself and a Pipeline hides it, so the link would get no reasons. Tree models
and XGBoost need no scaling.

## 8. Evaluation

The server refuses to activate a model unless its manifest carries
`precision`, `recall`, `f1` and `false_positive_rate` (each 0 to 1), an
`evaluation_methodology` of at least 20 characters and a `dataset_provenance`
of at least 10. The server cannot check that the numbers are true. The console
labels them "supplied by the training pipeline (not computed by PhishGuard)".
Make them honest:

- Measure on the test part once, after every choice is made on validation.
- Split by registrable domain (the example does) and, if your data has dates,
  by time: train on older, test on newer.
- Report the test set's size and class balance, and the results by source and
  by URL shape that `train_example.py` writes to `metrics.json`. A model that
  is good on one source and poor on another is learning the source.
- Precision and false-positive rate at the deployed threshold matter more than
  accuracy, because a false positive interrupts someone's real work.
- Report the threshold you measured at and how you chose it. The server's
  default model thresholds are 50 (suspicious, warn) and 80 (high, block) on the
  0–100 score; also report metrics at your recommended thresholds.
- Write down what you excluded and why.
- Before handover, score the model on data from **another source** than the ones
  you trained on, in particular legitimate links with paths and query strings.
  `scripts/evaluate_model.py` in the PhishGuard repository does this from plain
  text lists of URLs without visiting them, with results per list, per URL shape
  and for legitimate deep links. A model that warns on many legitimate deep
  links will interrupt normal work, whatever its held-out metrics say.

## 9. Saving and checking the model

```bash
python scripts/make_manifest.py out/xgb-2027-01 --model-version 1.0.0 \
    --training-date 2027-01-15 --provenance "..." --methodology "..." \
    --metrics out/xgb-2027-01/metrics.json
python scripts/verify_artifact.py out/xgb-2027-01
```

- The directory name is the model id: lower-case letters, digits, `.`, `_` and
  `-`, up to 64 characters.
- `make_manifest.py` detects the artifact format, fills in the SHA-256, the
  schema version and the feature names, copies the metrics, threshold and
  recommended thresholds from your file (it never computes or invents them),
  adds the verification samples, and runs the server's validation.
- `verify_artifact.py` runs every check the server runs, including recomputing
  the verification samples, prints the format, the explanation method and the
  recommended thresholds, and scores sample URLs with the server's provider.
  Exit code 0 means the server would accept the model.
- Never edit the artifact after writing the manifest: the server compares the
  SHA-256 on every load, and a model whose samples no longer reproduce is
  refused.

## 10. Registration and activation

Hand the model directory to a PhishGuard administrator with a short note: the
provenance, the metrics and where you measured them, the explanation method,
and the recommended thresholds.

The administrator then:

1. Copies the directory into the server's models directory:

   ```bash
   docker compose cp ./xgb-2027-01 backend:/data/models/xgb-2027-01
   ```

2. Registers it: console **Models and metrics → Scan for models**, or
   `docker compose exec backend phishguard register-models`. The scan
   validates the manifest, the SHA-256 and the schema, loads the model once and
   recomputes the verification samples. Problems are listed per model.
3. Reviews the metrics, methodology and recommended thresholds, ticks the
   confirmation and chooses **Activate**. The API equivalent is
   `POST /api/v1/models/{id}/activate` with `{"confirm": true}`. Activation
   clears all cached verdicts, so the next check uses the model. It is recorded
   in the audit log.
4. Sets the model thresholds in **Settings** if the recommended ones should be
   used (they are never applied automatically), then watches the first days of
   verdicts and false-positive reports.

To undo: **Roll back** returns to the previously active model if it still
validates, otherwise to heuristic rules. **Use heuristic rules** deactivates
every model. If the active model's file changes or fails to load, the server
logs the reason, uses heuristic rules, and shows the reason in the console.

Apart from the recommended shipped model, which a fresh install turns on in
monitoring-only mode, a model is never activated automatically, including after
retraining.

## 11. Retraining integration

The server can retrain any of the five model types itself, and can also hand
data to your own pipeline:

- `docker compose exec backend phishguard retrain --algorithm xgboost
  --base-dataset <csv> [--include-feeds]` trains inside the server image from
  approved console feedback, enabled threat feeds and an optional base dataset
  in the format `scripts/featurize.py` writes. It uses the same
  train/validation/test split by site, the same threshold selection and the same
  file formats as `train_example.py`, registers the model under a new id and
  never activates it. The web service never runs it. Other options:
  `--val-size`, `--test-size`, `--threshold`, `--suspicious-fpr`, `--high-fpr`,
  `--n-estimators`, `--max-depth`.
- Console **Retraining → Prepare dataset** writes the export described in
  section 4 to the server's exports directory for an external pipeline.
- Your pipeline must produce a new model directory with a **new model id**
  (for example `xgb-2027-02`), never overwrite an existing one, and go through
  the same scan, review and activation by an administrator.
- Keep the external corpus and the exports separate in your methodology, so
  each retrain can be compared with the last on the same held-out set.
- A retrained model must be compared with the active one on the same test set
  before activation. Record both results in the methodology.

## 12. When the feature schema changes

The feature schema version is part of the contract.

- Any change in feature names, order or meaning, or in the brand or keyword
  lists, bumps `FEATURE_SCHEMA_VERSION` in the server. A major bump makes every
  existing model incompatible: the server will not activate it, and an active
  one falls back to heuristics.
- After a bump, build a new kit from the server repository
  (`python scripts/build_ml_training_kit.py`), re-featurise your data with the
  new kit and retrain. Do not reuse old feature files.
- A kit and a model with different schema versions will not work together.
  `check_parity.py` and `verify_artifact.py` both say so.

## 13. Checklist before handover

- [ ] `check_parity.py` passed in the training environment.
- [ ] URLs featurised in serving form (no `--raw`), with a `source` per row and
      scheme-less rows skipped or the choice recorded.
- [ ] `audit_dataset.py` run, and each warning fixed or explained in the
      methodology.
- [ ] Train, validation and test split by registrable domain, and by time if
      possible.
- [ ] Hyper-parameters, feature choices and thresholds chosen on validation only.
- [ ] Test metrics overall, by source and by URL shape, plus results on an
      independent source with legitimate deep links, written into the
      methodology.
- [ ] Provenance names every data source, its licence and date range.
- [ ] `verify_artifact.py` printed PASS, the verification samples reproduced,
      and the explanation method is what you expected.
- [ ] Note to the administrator: model id, metrics, explanation method,
      recommended thresholds.
