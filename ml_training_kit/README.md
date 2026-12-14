# PhishGuard ML training kit

This kit lets you train a phishing-URL classifier that the PhishGuard server can
load, on your own machine or in a Kaggle CPU notebook, without the rest of the
PhishGuard application.

While no model is active, every PhishGuard verdict comes from heuristic rules
and the console says **"Trained model off — heuristic rules decide."**
PhishGuard ships two models, `lr-baseline-v1` and `xgb-multisource-v1`; a fresh
install turns on `xgb-multisource-v1` in monitoring-only mode only, where the
rules still decide. Read "Training data" and "Evaluation" in
`ML_TRAINING_HANDOVER.md` and the model's own `metrics.json` for why neither
decides by default. The kit itself contains no trained model and no
metrics.

Version 2.1.0 uses feature schema 1.1.0: 63 features, the original 35 followed
by 28 new ones (top-level-domain risk, shared-hosting platforms, host-name
character statistics, where phishing words appear, path and query statistics,
all listed in `MODEL_INTEGRATION_SPEC.md`). Models
trained with kit 2.0.0 on the 35 features of schema 1.0.0 still load. An
XGBoost model trained with early stopping is exported with only its best
rounds, so the server's probabilities match `predict_proba` exactly.

## What is in the kit

| Path | What it is |
|---|---|
| `ML_TRAINING_HANDOVER.md` | The detailed handover: data, features, training, evaluation, explainability, registration, retraining. Read this first. |
| `MODEL_INTEGRATION_SPEC.md` | The exact contract a model and its manifest must meet, and how the server uses the model. |
| `phishguard_detection/` | The server's own feature extraction, artifact checks and model provider, copied unchanged. Do not edit. |
| `feature_schema.json` | Feature names, order, types, encoding and schema version (1.0.0), machine-readable. |
| `KIT_MANIFEST.json` | Kit version, the server commit it was built from, the server's package versions, and SHA-256 checksums of the copied files. |
| `requirements.txt` | Python packages, pinned to the versions the server runs. |
| `scripts/` | Command-line tools, listed below. |
| `notebooks/kaggle_training_template.ipynb` | A Kaggle CPU notebook that runs the whole workflow. |
| `examples/` | A 24-row synthetic input file, its features, the server's parity vectors and a manifest template. Format examples only. |

| Script | Purpose |
|---|---|
| `scripts/check_parity.py` | Confirms this environment computes exactly the server's feature values. Run it first, every time. |
| `scripts/featurize.py` | `url,label[,source]` CSV → feature CSV, using the server's code. Skips rows without a scheme by default and reports them per label. |
| `scripts/audit_dataset.py` | Looks for shortcuts in a featurised dataset (URL shape, https share or one feature separating the labels within a source) before you train. |
| `scripts/train_example.py` | An example training run: XGBoost, random forest, extra trees, gradient boosting or logistic regression; train/validation/test split by site; thresholds chosen on validation; test results by source and URL shape; the artifact in the server's format. A starting point, not a recommended model. |
| `scripts/ablation.py` | Shows on validation data what each group of features adds. |
| `scripts/make_manifest.py` | Writes `manifest.json` and runs the server's validation. |
| `scripts/verify_artifact.py` | Runs every check the server runs before registering and activating a model, plus test predictions. |
| `scripts/predict_example.py` | Example inference: score URLs exactly as the server does. |
| `scripts/make_test_fixture.py` | Makes a deliberately useless model directory to test the toolchain. Never deploy it. |

## Quick start

Python 3.12 matches the server; 3.10 or later should work.

```bash
pip install -r requirements.txt
python scripts/check_parity.py                       # must print PASS
python scripts/featurize.py your_urls.csv features.csv
python scripts/audit_dataset.py features.csv           # read the warnings
python scripts/train_example.py features.csv out/xgb-2027-01 --algorithm xgboost
python scripts/make_manifest.py out/xgb-2027-01 \
    --model-version 1.0.0 --training-date 2027-01-15 \
    --provenance "Which corpus, its licence, collection dates, how labels were made" \
    --methodology "Split method, test size and balance, leakage controls, how thresholds were chosen" \
    --metrics out/xgb-2027-01/metrics.json
python scripts/verify_artifact.py out/xgb-2027-01     # must print PASS
python scripts/predict_example.py out/xgb-2027-01 "https://login.example.test/verify"
```

Then hand the `out/xgb-2027-01` directory to a PhishGuard administrator, who
registers and activates it as described in `ML_TRAINING_HANDOVER.md`.

To check the toolchain before you have real data:

```bash
python scripts/featurize.py examples/example_training_input.csv /tmp/features.csv
python scripts/train_example.py /tmp/features.csv /tmp/x --allow-small --dry-run
python scripts/make_test_fixture.py /tmp/toolchain-test-fixture
python scripts/verify_artifact.py /tmp/toolchain-test-fixture
```

## Rules that matter most

- Featurise with this kit's code only. A reimplementation gives a model that
  sees different numbers in production.
- Featurise URLs in the form the browser extension sends (the default in
  `featurize.py`): no `#fragment`, no `user:password@`, lower-case host,
  punycode, no default port.
- Save models with `train_example.py`'s `save_model`, or the exporters in
  `phishguard_detection/providers/tree_export.py`. Logistic regression goes to
  skops; scikit-learn tree models go to PhishGuard's data-only tree JSON;
  XGBoost goes to its own JSON format. Pickle, joblib, XGBoost binary files,
  `HistGradientBoostingClassifier`, LightGBM and custom classes are refused by
  the server.
- Keep the verification samples that `train_example.py` writes. The server
  recomputes them and refuses a model whose results differ.
- Choose thresholds on the validation part and measure the test part once.
- Put real held-out metrics in the manifest. The server refuses to activate a
  model without them, and it cannot check that they are true.
