# Model integration

How detection providers fit into PhishGuard, and what changes when a trained
model arrives. For the data and artifact contract a model trainer has to meet,
see [ML_TRAINING_HANDOVER.md](ML_TRAINING_HANDOVER.md). The ML training kit
(`scripts/build_ml_training_kit.py`) carries the full contract as
`MODEL_INTEGRATION_SPEC.md`.

## Current state

While no model is active, every verdict comes from the heuristic provider,
and the console, the API (`GET /api/v1/models/status`) and every verdict say
so: `detection_mode: "heuristic"`, `score_type: "heuristic_score"`, and the
status text **"Trained model off — heuristic rules decide."** In
monitoring-only mode the heuristic provider still decides and the model's
result is recorded beside it.

### The shipped model

`models/lr-baseline-v1/` (manifest, metrics and `model.skops`) is a logistic
regression trained by the project's ML developer on PhiUSIIL (UCI 967,
CC BY 4.0) with the kit. The backend image copies `models/` to
`/app/bundled-models` and sets `PHISHGUARD_BUNDLED_MODELS_DIR`. At start-up
`install_bundled_models` (`backend/app/services/bundled_models.py`) does, for each
bundled model directory:

1. skip symbolic links; read the manifest and require that `model_id` equals the
   directory name;
2. run the same `validate_artifact` check used for activation (SHA-256, feature
   schema, metrics, skops trusted types only) and skip the model if it fails;
3. if the models directory already has a model with that id: do nothing when the
   hash matches, and keep the existing one (logging why) when it differs;
4. otherwise copy the three files to a staging directory, validate the copy, and
   rename it into place;
5. register it. Only on a fresh install is the recommended model then turned
   on, in warnings-only mode (below); any other activation stays an
   administrator action with a confirmation.

`phishguard install-bundled-models` runs the same step by hand.

On independent data `lr-baseline-v1` warns on nearly every legitimate link
that has a path or query (see [TEST_REPORT.md](TEST_REPORT.md)), because in its
training data legitimate URLs are mostly home pages. It is kept for comparison.

`models/xgb-multisource-v1/` (manifest, metrics and an XGBoost `model.json`,
feature schema 1.1.0) was trained in round 5 on four sources split by site.
Its manifest carries `recommended_thresholds` (suspicious 0.881, high 0.984)
chosen on validation sites, and its `metrics.json` holds the test-split and
independent results. On independent data it caught 67.1% of phishing links at
a 1.50% legitimate warning rate, short of the 90% and 1% targets. It is the
recommended model (`PHISHGUARD_RECOMMENDED_MODEL_ID`, default
`xgb-multisource-v1`). When a start-up copies it in and no model was ever
activated (a fresh install), the backend turns it on in warnings-only mode,
warning from 98 instead of the suggested 88.10 (`INSTALL_WARN_AT`; the
[model card](MODEL_CARD.md#the-threshold-used-at-install) says why) and rating
High risk from 98.41, and writes a `model.activated` audit entry by "setup".
`PHISHGUARD_ACTIVATE_BUNDLED_MODEL=false` turns this off. If the model is off
later, the console's **Set up trained detection** panel shows its evaluation
report and activates it with those thresholds in monitoring-only or
warnings-only mode.

## Enforcement modes for trained models

| Mode | What the model does | Who decides what the browser sees |
|---|---|---|
| `monitor` (default when an administrator activates a model) | Scores every check; the result is stored on the verdict as `shadow` with its explanations | The heuristic rules |
| `warn_only` (a fresh install) | Decides the verdict; a `block` becomes `warn` (`action_capped: true`) | The model, or the rules when only they rate the link High; neither blocks |
| `enforce` | Decides the verdict with the actions in Settings | The model, or the rules when only they rate the link High |

`enforce` cannot be chosen at activation; it needs a separate
`POST /api/v1/models/enforcement` with `confirm: true` (console: **What the
model may do**, second confirmation). Allow and block lists and exact
threat-feed matches decide first in every mode. The **Model results on your
traffic** panel counts what the model did or would have done and lists links it
rated higher than the rules, for review before turning on blocking.

## Detection modes

| Mode | Provider | Score | Where it can run |
|---|---|---|---|
| `heuristic` | `HeuristicDetectionProvider` | `heuristic_score`: sum of rule weights clamped to 0–100. Not a probability. | Always; it is the default and the fallback |
| `trained_model` | `SklearnDetectionProvider` | `model_probability`: `predict_proba` for class 1, × 100. Calibrated only if the trainer calibrated it. | After an administrator activates a validated model |
| `test_mock` | `MockDetectionProvider` | `mock_score`: a fixed test value | Only when `PHISHGUARD_ENV=test` **and** `PHISHGUARD_ALLOW_MOCK_PROVIDER=true`. Settings refuse to load if the mock is enabled in production. |

Every verdict carries `detection_mode`, `score_type`, `model_version` and
`explanation_method`, and the console and the extension's warning page show the
mode in words, so a heuristic score is never presented as a model probability.

## The provider interface

`detection/phishguard_detection/providers/base.py`:

```python
class DetectionProvider(ABC):
    mode: DetectionMode

    @property
    @abstractmethod
    def version(self) -> str: ...

    @abstractmethod
    def predict(self, features: FeatureSet, thresholds: Thresholds) -> ProviderResult: ...
```

`ProviderResult` holds `prediction` (`phishing`, `benign` or `unknown`),
`risk_score` (0–100 or `None`), `score_type`, `risk_level`, `explanations`
(each with `feature`, `value`, `contribution`, `explanation`),
`explanation_method`, `model_version`, `detection_mode`, `latency_ms` and
`summary`.

Providers receive a finished `FeatureSet`. They never see the network and never
fetch the URL. Policy (admin lists, threat feeds) is applied afterwards by the
backend's checker, so a provider only answers "how risky do these features look".

## How the backend picks a provider

`backend/app/services/model_registry.py`, `ProviderManager.current()`:

1. If no model row is active, use heuristics.
2. If one is active, load it with `SklearnDetectionProvider.from_directory()`,
   which re-reads the manifest, re-checks the SHA-256, loads the artifact by its
   `artifact_format` (skops with trusted types only, PhishGuard tree JSON read
   as data, or XGBoost JSON after a structure check) and recomputes the
   manifest's verification samples.
3. If any of that fails, log the error, use heuristics, and set the status text to
   "Active model X failed to load (...); heuristic protection active."

The loaded provider is cached in the process. Activation, rollback and
deactivation invalidate it and clear the decision cache in Redis, so the next
check uses the new provider.

The thresholds used depend on the mode: heuristic 30/60 and model 50/80 by
default, both editable in Settings.

## Model lifecycle

| Step | Console | API | CLI |
|---|---|---|---|
| Register | Models → Scan for models | `POST /api/v1/models/scan` (admin) | `phishguard register-models` |
| Inspect | Models page | `GET /api/v1/models`, `GET /api/v1/models/status` | — |
| Activate | Set up trained detection panel, or Activate on a model row: start mode, reason, confirmation, optionally the suggested thresholds | `POST /api/v1/models/{id}/activate` with `{"confirm": true}`, optionally `"apply_recommended_thresholds": true` and `"enforcement": "monitor"` or `"warn_only"` (admin) | — |
| Change mode | What the model may do | `POST /api/v1/models/enforcement` `{mode, confirm, reason}` (admin) | — |
| Roll back | Roll back | `POST /api/v1/models/{id}/rollback` (admin) | — |
| Use heuristics | Use heuristic rules | `POST /api/v1/models/deactivate` (admin) | — |

Activation refuses with `400 confirmation_required` without the confirmation,
`422 model_invalid` if validation fails, `422 metrics_required` if the
manifest's metrics or methodology are missing or out of range,
`422 no_recommended_thresholds` if `apply_recommended_thresholds` is asked for a
model whose manifest has none (checked before anything changes), and
`409 already_active`. With `apply_recommended_thresholds`, the model's
suggested thresholds become the trained-model thresholds in Settings (as
risk scores, probability times 100) and the audit entry records the old and new
values. Activation saves the trained-model thresholds in effect on the new model's
record, and rollback restores them (recorded in the audit entry); before
14 December 2026 rollback left the suggested thresholds in place, which this
round fixed. Rollback and deactivation return the mode to `monitor`. Every
lifecycle action is written to the audit log.

Rollback is allowed only on the active model. It reactivates the model that was
active before it if that one still validates; otherwise it returns to
heuristics.

## Model formats

`detection/phishguard_detection/providers/model_engines.py` has one engine per
format; each gives `predict_proba(vector)` and per-feature `contributions`.

| `artifact_format` | Engine | Models | `explanation_method` |
|---|---|---|---|
| `skops` | `SkopsEngine` | scikit-learn estimators skops trusts by default (linear models in practice) | `linear_contribution` |
| `phishguard_tree_json` | `TreeJsonEngine` (`tree_ensemble.py`) | scikit-learn decision tree, random forest, extra trees, gradient boosting | `tree_path_contribution` |
| `xgboost_json` | `XGBoostEngine` (`xgboost_model.py`) | XGBoost gbtree, binary:logistic | `tree_shap` |
| `xgboost_char_stack` | `XGBoostCharEngine` (`char_model.py` and `xgboost_model.py`) | one JSON file: a character-level CNN (numpy forward pass) whose score is a 64th XGBoost input, `char_model_score`, after the 63 schema features | `tree_shap` over all 64 inputs |

Why not skops for trees: skops 0.16 refuses `sklearn.tree._tree.Tree` under its
default trusted types, and PhishGuard does not widen that list (a test checks
that it still refuses). The tree JSON format is plain numbers read by
PhishGuard's own code, so loading it runs no code from the file.
`tree_export.py` writes it from a fitted scikit-learn model and returns
verification samples. XGBoost's own JSON is read by XGBoost after
`check_xgboost_json` confirms the objective, booster, feature count and names
and tree count; binary and UBJSON files are refused. The server image installs
`xgboost-cpu` (the `detection[xgboost]` extra). `HistGradientBoostingClassifier`
is not supported.

Adding another format (ONNX, LightGBM) needs code, not configuration: an engine
that loads the artifact from the bytes it hashed without running untrusted code,
an entry in `ARTIFACT_FORMATS` and `load_model` in `artifacts.py`, per-feature
contributions that add up to the output, and tests including a refused tampered
artifact.

## Retraining

Console → Retraining → **Prepare dataset** (or `phishguard export-dataset`)
writes an export of approved feedback and, optionally, threat-feed URLs for an
external pipeline. The job ends as **"Dataset ready"** or **"No labelled data yet"**.

`phishguard retrain` (`backend/app/services/retraining.py`) trains inside the
server's own image, from the command line, so the web service never runs
training:

```bash
docker compose exec backend phishguard retrain \
  [--algorithm logistic_regression|random_forest|extra_trees|gradient_boosting|xgboost] \
  [--base-dataset /data/base.csv] [--include-feeds] [--no-feedback] \
  [--model-id xgb-retrained-2027-01] [--val-size 0.2] [--test-size 0.2] [--seed 0] \
  [--threshold 0.5] [--suspicious-fpr 0.05] [--high-fpr 0.01] \
  [--n-estimators N] [--max-depth N] [--min-per-class 50]
```

1. Rows: administrator-approved false-positive (label 0) and false-negative
   (label 1) reports, using the features stored with the verdict; with
   `--include-feeds`, active indicators of enabled, non-fixture feeds (label 1,
   original feature vectors captured before URL redaction; legacy rows without
   vectors are skipped until resync); with `--base-dataset`, a CSV of `label`,
   optional `registrable_domain` and `source`, and the 63 features (0/1 or
   True/False for flags; at most 2 million rows and 2 GiB). Pending and rejected
   reports are never used. Rows with missing or non-numeric values are skipped
   and counted.
2. Split with `GroupShuffleSplit` by registrable domain into train, validation
   and test, so no site is in two parts. Each part needs both classes, and each
   class needs `--min-per-class` rows, or the job ends as **"Not enough labelled
   data to train"**.
3. Train the chosen algorithm (default `logistic_regression`). On validation,
   pick the decision threshold (best F1, unless `--threshold` is given) and the
   recommended thresholds (lowest scores with validation false-positive rate at
   most `--suspicious-fpr` and `--high-fpr`). Then measure the test part once:
   precision, recall, F1 and false-positive rate at those thresholds, also per
   source and per URL shape. XGBoost stops early on the validation part
   (average precision, 100 rounds without improvement) and is saved with only
   its best rounds. When a model is active, both it and the new model are
   scored on the same test sites (up to 20,000 rows) at the console's
   suspicious threshold and at the new model's, and the result is stored as
   `comparison_with_active_model`; the active model may have been trained on
   some of those sites.
4. Save in the algorithm's format (skops for logistic regression, tree JSON for
   scikit-learn trees, XGBoost JSON for XGBoost) with verification samples from
   the test part to a staging directory, run `validate_artifact`, then rename
   into the models directory under a new id. An existing model id is refused, so
   a retrain never overwrites a model.
5. Register the model and record the job (status **"Model trained and
   registered, not active"**) and an audit entry. It is never activated, and the
   recommended thresholds are applied only if an administrator chooses them
   when activating.

The exit code is 0 only when a model was trained and registered.

`phishguard-pipeline train` is a placeholder that prints that training is not
configured.
