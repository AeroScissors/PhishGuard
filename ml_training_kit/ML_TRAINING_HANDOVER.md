# ML training handover

This document is for the developer who trains PhishGuard's models. It
explains what the server expects, how to produce training data that matches
what the server sees, how to train and evaluate on a Kaggle CPU notebook, and
how an administrator registers, activates and rolls back the model.

The exact rules a model must meet are in
[MODEL_INTEGRATION_SPEC.md](MODEL_INTEGRATION_SPEC.md). This document explains
them and the reasons behind them.

## 1. Where things stand

- Until an administrator activates a model, every verdict comes from heuristic
  rules. The console, the API and every verdict say
  **"Not trained — heuristic protection active."** and report the score as
  `heuristic_score`, which is not a probability.
- PhishGuard ships one model trained with this kit, `lr-baseline-v1` (logistic
  regression on PhiUSIIL). It is registered at start-up and not active, because
  on independent data it warns on nearly every legitimate link with a path or
  query. Section 4 explains why, and section 8 says how to catch this before
  handover.
- The server already contains a model provider for scikit-learn models saved
  with skops. Once an administrator activates a model that passes validation,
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
3. The server parses the address as text and computes the 35 features of
   schema 1.0.0. Nothing is fetched: no DNS, WHOIS, page content or
   certificate data.
4. The active provider scores the feature vector. With a model active this is
   `predict_proba([vector])[0][1] × 100`. The model replaces the heuristic
   rules; the two scores are not combined.
5. Policy is applied on top of the score: administrator allow and block rules
   and threat-feed matches always win over the model.
6. The risk level is set by the console's model thresholds (suspicious at 50,
   high at 80 by default) and the policy decides whether to allow, warn or block.

Your model only answers step 4: how likely these 35 numbers are to come from a
phishing URL.

## 3. Features

The schema is in `feature_schema.json` and, with descriptions, in
`MODEL_INTEGRATION_SPEC.md`. In short:

- 35 values, always in the same order, always present. There are no missing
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
`1` = phishing and `0` = legitimate. See `examples/example_training_input.csv`
(24 synthetic rows on reserved domains, for format only).

Output: `label`, `registrable_domain`, then the 35 features in order.
`registrable_domain` is not a feature. It is there so the split can keep all
URLs of one site on the same side.

Things that make or break a URL model:

- **Legitimate URLs must look like real traffic**, not just home pages. If all
  legitimate examples are `https://site.com/` and all phishing examples have
  long paths, the model learns "long path = phishing" and blocks every deep
  link in a SaaS app. Include login pages, webmail, document links, shop
  checkouts, links with tracking parameters, and URL shorteners used
  legitimately.
- **This is not hypothetical.** `lr-baseline-v1` was trained on PhiUSIIL, where
  legitimate URLs are almost all home pages. Its held-out metrics on PhiUSIIL
  were excellent (false-positive rate 0.003), but on real legitimate links it
  warned on every one with a path or query, because `path_length`,
  `query_length` and `subdomain_count` carry large weights. If a public dataset
  is mostly home pages on one side, add legitimate deep links of your own
  (exported bookmarks, proxy logs you are allowed to use, links from your own
  documents) or drop the path and query features for that dataset.
- **Deduplicate** by exact URL, and consider capping URLs per registrable
  domain so a few large sites do not dominate.
- **Time matters.** Phishing changes quickly. Prefer recent data and test on
  newer data than you train on.
- **Do not visit the URLs.** The features are text-only and the kit never
  fetches anything. Live phishing pages can be harmful to open.

### PhishGuard's own exports

An administrator can export what PhishGuard has learned in operation (console:
**Retraining → Prepare dataset**, or `phishguard export-dataset` in the backend
container). The file has columns `sample_id, source, label` and the 35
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
session has enough memory and time for a random forest on a few hundred
thousand URLs.

1. Upload `ML_TRAINING_KIT.zip` as a Kaggle dataset, and your labelled CSV as a
   second dataset (or add a public dataset whose licence you have checked).
2. Start a notebook with both datasets attached. Internet access must be on for
   `pip install`.
3. In the notebook: copy the kit to `/kaggle/working/ML_TRAINING_KIT`,
   `pip install -r requirements.txt`, then **restart the kernel** if pip
   replaced scikit-learn or numpy (Kaggle images ship other versions, and an
   already-imported old version stays in memory).
4. Run `check_parity.py`. Stop if it fails.
5. Featurise, train, write the manifest, verify, and download the model
   directory as a ZIP from the notebook's output.

Why the versions are pinned: the server runs scikit-learn 1.10.0 and skops
0.16.0 (see `KIT_MANIFEST.json`). A model saved with a different scikit-learn
version may load with warnings or behave differently, and skops refuses some
cross-version loads. Train with the pinned versions.

## 6. Training

`scripts/train_example.py` is a working example, not a recommendation:

- it reads the featurised CSV into a plain float64 numpy array, the way the
  server calls the model (fitting on a DataFrame would store column names and
  produce warnings at serving time);
- it splits with `GroupShuffleSplit` by registrable domain, so no site appears
  on both sides;
- it fits one of `random_forest` (default), `extra_trees` or
  `logistic_regression`;
- it measures precision, recall, F1 and false-positive rate on the held-out
  part at `--threshold`, writes `metrics.json`, saves `model.skops` and checks
  that skops would load it with its default trusted types;
- it refuses to run on fewer than 2,000 rows unless `--allow-small` is given,
  and `--dry-run` shows the split without fitting.

You are free to use any scikit-learn classifier that meets the contract.
Reasonable things to try: random forests and extra trees with
`class_weight`, `HistGradientBoostingClassifier` (but see explainability
below), and probability calibration. If you calibrate with
`CalibratedClassifierCV`, check that `verify_artifact.py` passes and note which
explanation method it reports.

Choose hyper-parameters on a validation split carved out of the training part,
never on the test part.

## 7. Explainability

Every verdict shows up to six reasons on the warning page and in the console.
With a model active, they come from the model:

| Model | `explanation_method` | What the user sees |
|---|---|---|
| Random forest, extra trees, gradient boosting, a single decision tree, **with `shap` installed on the server** | `shap_tree` | Per-link SHAP values: "url_length = 142 increased the model's risk estimate." |
| The same models, **without `shap`** (the default server image) | `global_importance` | The model's global feature importances, labelled "not specific to this link". |
| `LogisticRegression` and other linear models with `coef_` | `linear_contribution` | Coefficient × raw feature value for this link. |
| Pipelines, `HistGradientBoostingClassifier`, calibrated wrappers and anything else without `estimators_`, `tree_`, `coef_` or `feature_importances_` | `none` | No model reasons; only policy and threat-feed reasons, if any. |

Requirements and advice:

- Administrators and the Cehpoint brief expect a reason for each warning.
  Prefer a model that gives `shap_tree` or `linear_contribution`.
- `shap` is not in the default server image. To enable SHAP, the server
  administrator installs the `detection[explain]` extra in the backend image.
  Tell them in your handover note if your model needs it.
- A linear model is explained as coefficient × **raw** value. If you scale
  features, scale them inside the model's own weights (fit on standardised
  data, then convert the coefficients back) rather than with a `StandardScaler`
  in a Pipeline, because the Pipeline hides `coef_` from the server.
- `verify_artifact.py` prints the explanation method the server will use. Check
  it before you hand over.

## 8. Evaluation

The server refuses to activate a model unless its manifest carries
`precision`, `recall`, `f1` and `false_positive_rate` (each 0 to 1), an
`evaluation_methodology` of at least 20 characters and a `dataset_provenance`
of at least 10. The server cannot check that the numbers are true. The console
labels them "supplied by the training pipeline (not computed by PhishGuard)".
Make them honest:

- Measure on a held-out set never used for training or tuning.
- Split by registrable domain (the example does) and, if your data has dates,
  by time: train on older, test on newer.
- Report the test set's size and class balance. Precision and false-positive
  rate at the deployed threshold matter more than accuracy, because a false
  positive blocks someone's real work.
- Measure the false-positive rate separately on a set of legitimate business
  URLs: webmail, SaaS sign-in pages, banks and payment pages the customer
  uses, document-sharing links. These share many "phishing-like" features.
- Report the threshold you measured at. The server's default model thresholds
  are 50 (suspicious, warn) and 80 (high, block) on the 0–100 score, so
  metrics at 0.5 describe the warn threshold. Also report metrics at 0.8.
- Write down what you excluded and why.
- Before handover, also score the model on data from **another source** than
  the one you trained on, in particular legitimate links with paths and query
  strings. `scripts/evaluate_model.py` in the PhishGuard repository does this
  from plain text lists of URLs without visiting them, and reports how many
  links it would warn on split by "host only" and "with path or query". A model
  that warns on most legitimate deep links will block normal work, whatever its
  held-out metrics say.
- Logistic regression on raw counts saturates easily: one long path can push
  the probability to 1. A tree model (`feature_importances_`, explained as
  `global_importance`, or `shap_tree` when `shap` is installed) is less
  sensitive to this. A scikit-learn `Pipeline` with a scaler would load, but the
  server sees no `coef_` on a pipeline and would give no per-link explanations,
  so check the explanation method before handover (section 7).

## 9. Saving and checking the model

```bash
python scripts/make_manifest.py out/rf-2027-01 --model-version 1.0.0 \
    --training-date 2027-01-15 --provenance "..." --methodology "..." \
    --metrics out/rf-2027-01/metrics.json
python scripts/verify_artifact.py out/rf-2027-01
```

- The directory name is the model id: lower-case letters, digits, `.`, `_` and
  `-`, up to 64 characters.
- `make_manifest.py` fills in the SHA-256, the schema version and the feature
  names, copies the metrics from your file (it never computes or invents
  them), and runs the server's validation.
- `verify_artifact.py` runs every check the server runs and scores sample URLs
  with the server's provider. Exit code 0 means the server would accept the
  model.
- Never edit `model.skops` after writing the manifest: the server compares the
  SHA-256 on every load and falls back to heuristics on a mismatch.

## 10. Registration and activation

Hand the model directory to a PhishGuard administrator with a short note: the
provenance, the metrics and where you measured them, the explanation method,
and whether the server needs `shap`.

The administrator then:

1. Copies the directory into the server's models directory:

   ```bash
   docker compose cp ./rf-2027-01 backend:/data/models/rf-2027-01
   ```

2. Registers it: console **Models and metrics → Scan for models**, or
   `docker compose exec backend phishguard register-models`. The scan
   validates the manifest, the SHA-256, the schema and loads the model once.
   Problems are listed per model.
3. Reviews the metrics and methodology, ticks the confirmation and chooses
   **Activate**. The API equivalent is `POST /api/v1/models/{id}/activate`
   with `{"confirm": true}`. Activation clears all cached verdicts, so the next
   check uses the model. It is recorded in the audit log.
4. Watches the first days of verdicts and false-positive reports, and adjusts
   the model thresholds in **Settings** if needed.

To undo: **Roll back** returns to the previously active model if it still
validates, otherwise to heuristic rules. **Use heuristic rules** deactivates
every model. If the active model's file changes or fails to load, the server
logs the reason, uses heuristic rules, and shows the reason in the console.

A model is never activated automatically, including after retraining.

## 11. Retraining integration

The server can retrain a logistic regression itself, and can also hand data to
your own pipeline:

- `docker compose exec backend phishguard retrain --base-dataset <csv>
  [--include-feeds]` trains inside the server image from approved console
  feedback, enabled threat feeds and an optional base dataset in the format
  `scripts/featurize.py` writes. It splits by registrable domain, measures the
  held-out sites, writes a manifest, saves with skops under a new model id and
  registers the model without activating it. The web service never runs it.
- Console **Retraining → Prepare dataset** writes the export described in
  section 4 to the server's exports directory for an external pipeline (yours,
  for a model type the built-in command does not train).
- Your pipeline must produce a new model directory with a **new model id**
  (for example `rf-2027-02`), never overwrite an existing one, and go through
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
- [ ] URLs featurised in serving form (no `--raw`), redirect wrappers handled.
- [ ] Training and test split by registrable domain, and by time if possible.
- [ ] Hyper-parameters chosen without the test set.
- [ ] Metrics at 0.5 and 0.8 on the held-out set, plus false-positive rate on
      legitimate business URLs, written into the methodology.
- [ ] Provenance names every data source, its licence and date range.
- [ ] `verify_artifact.py` printed PASS, and the explanation method is what you
      expected.
- [ ] Note to the administrator: model id, metrics, explanation method,
      whether `shap` is needed.
