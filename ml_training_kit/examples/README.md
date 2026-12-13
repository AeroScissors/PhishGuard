# Examples

Everything in this folder is a **format example**, not training data.

- `example_training_input.csv`: 24 made-up URLs on reserved test and
  documentation domains (`.test`, `.example`, `example.com`, `192.0.2.x`,
  `203.0.113.x`) with labels, to show the input format (`url,label`, where
  `1` = phishing and `0` = legitimate). A model trained on these rows would be
  useless. Use a real, licensed, labelled corpus.
- `example_features.csv`: what `scripts/featurize.py` writes for that file.
- `parity_vectors.json`: feature vectors computed by the PhishGuard server's own
  code when the kit was built. `scripts/check_parity.py` recomputes them.
- `manifest.example.json`: the manifest format with placeholder values, shown
  for an XGBoost model (`artifact_format: xgboost_json`, `model.json`). For
  logistic regression the format is `skops` and the file `model.skops`; for
  scikit-learn tree models it is `phishguard_tree_json` and `model.json`.
  `scripts/make_manifest.py` writes all of this for you. The server refuses a
  manifest with placeholders.
