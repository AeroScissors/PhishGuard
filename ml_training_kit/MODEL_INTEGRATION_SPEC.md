# Model integration specification

Feature schema **1.1.0** (63 features), manifest format **1**. Models built on
schema 1.0.0 (the first 35 features) are still accepted: the server gives them
the first 35 values. This is the contract between a
trained model and the PhishGuard server. The server enforces every "must"
below; `scripts/verify_artifact.py` runs the same checks with the server's own
code. Background and advice are in [ML_TRAINING_HANDOVER.md](ML_TRAINING_HANDOVER.md).

## 1. Input

The model receives one row: a Python list of **63 floats** (35 for a schema
1.0.0 model) in the order of the
table below. The server builds it as

```python
vector = [float(features.values[name]) for name in FEATURE_NAMES]
model.predict_proba([vector])   # or the tree/XGBoost engine's equivalent
```

| Rule | Value |
|---|---|
| Length | 63 (schema 1.1.0) or 35 (schema 1.0.0) |
| Element type | float (float64) |
| Integer features | the integer as a float |
| Boolean features | 1.0 true, 0.0 false |
| Missing values | none: every feature is always computed |
| Source | the URL text only, in the form the extension sends (no fragment, no userinfo, lower-case punycode host, no default port); nothing is fetched |
| Column names | none: train on a numpy array, not a DataFrame (the XGBoost export sets the feature names itself) |

| Index | Name | Type | Meaning |
| --- | --- | --- | --- |
| 0 | `url_length` | int | Length of the full submitted URL in characters (after control characters are stripped). |
| 1 | `hostname_length` | int | Length of the ASCII (punycode) hostname. |
| 2 | `path_length` | int | Length of the path component. |
| 3 | `query_length` | int | Length of the query string (without '?'). |
| 4 | `subdomain_count` | int | Number of labels in front of the registrable domain. |
| 5 | `digit_count` | int | Number of ASCII digits in the URL. |
| 6 | `special_char_count` | int | Number of characters that are not letters, digits or one of / : . ? = &. |
| 7 | `hyphen_count` | int | Number of '-' characters in the hostname. |
| 8 | `url_entropy` | float | Shannon entropy (bits per character) of the full URL. |
| 9 | `hostname_entropy` | float | Shannon entropy (bits per character) of the hostname. |
| 10 | `suspicious_keyword_count` | int | Number of distinct suspicious keywords (login, verify, ...) in host, path and query. |
| 11 | `has_ip_host` | bool | Hostname is an IPv4 or IPv6 address. |
| 12 | `ip_obfuscated` | bool | IPv4 host written in decimal/octal/hex or shortened notation. |
| 13 | `is_ipv6_host` | bool | Hostname is an IPv6 literal. |
| 14 | `punycode_label_count` | int | Number of hostname labels encoded as punycode (xn--). |
| 15 | `has_non_ascii_host` | bool | Unicode form of the hostname contains non-ASCII characters. |
| 16 | `mixed_script_host` | bool | A single hostname label mixes letters from more than one script (e.g. Latin and Cyrillic). |
| 17 | `uses_https` | bool | URL scheme is https. |
| 18 | `tld_is_high_abuse` | bool | Top-level domain is on a short list of TLDs frequently abused for phishing. Weak signal on its own. |
| 19 | `tld_length` | int | Length of the public suffix (e.g. 'co.uk' = 5). |
| 20 | `registrable_domain_length` | int | Length of the registrable domain (eTLD+1). |
| 21 | `has_nonstandard_port` | bool | An explicit port other than 80/443 is used. |
| 22 | `percent_encoded_count` | int | Number of %XX escape sequences in the URL. |
| 23 | `has_double_encoding` | bool | URL contains percent-encoded percent signs (%25XX). |
| 24 | `has_credentials` | bool | URL contains userinfo (user[:password]@) before the host. Always 0 for checks from the extension. |
| 25 | `brand_in_subdomain` | bool | A known brand name appears as a subdomain label of a domain the brand does not own. |
| 26 | `brand_in_registrable_label` | bool | A known brand name is embedded in the registrable domain label of a domain the brand does not own. |
| 27 | `brand_in_path` | bool | A known brand name appears in the path or query of a domain the brand does not own. |
| 28 | `brand_lookalike_distance` | int | Smallest Damerau-Levenshtein distance between the registrable label and a brand name (10 = no brand within range). |
| 29 | `brand_homoglyph_match` | bool | After mapping look-alike characters (0->o, rn->m, Cyrillic a->a ...) the label equals a brand name but the domain is not the brand's. |
| 30 | `is_trusted_brand_domain` | bool | Registrable domain is one of the official domains in the brand list. |
| 31 | `path_depth` | int | Number of non-empty path segments. |
| 32 | `query_param_count` | int | Number of query parameters. |
| 33 | `has_embedded_url` | bool | Query or path contains another http(s) URL (possible redirect). |
| 34 | `is_url_shortener` | bool | Registrable domain is a known URL shortening service. |
| 35 | `host_digit_count` | int | Number of ASCII digits in the hostname. |
| 36 | `has_www` | bool | Hostname starts with 'www.'. |
| 37 | `longest_host_label` | int | Length of the longest dot-separated label of the hostname. |
| 38 | `registrable_label_digit_ratio` | float | Share of digits in the registrable domain label (e.g. 'shop24' in shop24.com). |
| 39 | `host_max_consonant_run` | int | Longest run of consecutive consonant letters in the hostname (random-looking names have long runs). |
| 40 | `host_vowel_ratio` | float | Share of vowels among the letters of the hostname. |
| 41 | `subdomain_length` | int | Length of the part of the hostname in front of the registrable domain. |
| 42 | `host_numeric_label` | bool | A hostname label in front of the public suffix consists only of digits (not an IP address). |
| 43 | `keyword_in_host` | int | Number of distinct suspicious keywords in the hostname. |
| 44 | `keyword_in_path` | int | Number of distinct suspicious keywords in the decoded path. |
| 45 | `keyword_in_query` | int | Number of distinct suspicious keywords in the decoded query. |
| 46 | `host_keyword_with_hyphen` | bool | The hostname contains a hyphen and a suspicious keyword (e.g. secure-login.example). |
| 47 | `tld_risk_score` | float | Phishing log-odds of the generic top-level domain from data/tld_risk.json; 0 for country-code, rare and unlisted TLDs. |
| 48 | `on_shared_hosting_platform` | bool | Hostname is a subdomain of a free or shared hosting platform where anyone can publish (data/hosting_platforms.json). |
| 49 | `path_script_or_archive_ext` | bool | The last path segment ends in .php, .asp, .aspx, .jsp, .cgi, .exe or .zip. |
| 50 | `path_html_ext` | bool | The last path segment ends in .htm or .html. |
| 51 | `path_has_wordpress_dir` | bool | The path contains a WordPress directory such as /wp-content/ or /wp-admin/ (often seen on compromised sites). |
| 52 | `path_token_count` | int | Number of words in the path, split on / - _ . = & ?. |
| 53 | `longest_path_token` | int | Length of the longest word in the path. |
| 54 | `path_digit_ratio` | float | Share of digits among the characters of the path. |
| 55 | `path_random_token` | bool | The path contains a random-looking word: 12+ characters with at least 2 digits and 4 letters. |
| 56 | `path_double_slash` | bool | The path contains '//'. |
| 57 | `path_ends_slash` | bool | The path ends with '/'. |
| 58 | `filename_length` | int | Length of the last path segment. |
| 59 | `path_upper_count` | int | Number of upper-case letters in the path. |
| 60 | `longest_query_value` | int | Length of the longest query parameter value. |
| 61 | `query_base64_like` | bool | The query contains a 24+ character run of base64-style characters (often an encoded e-mail address or token). |
| 62 | `has_email_address` | bool | The decoded path or query contains an e-mail address. |

The machine-readable version is `feature_schema.json`. The only valid way to
compute these values is the kit's `phishguard_detection` package.

## 2. Labels

| Label | Meaning |
|---|---|
| 1 | phishing |
| 0 | legitimate |

## 3. The model object

Three artifact formats are accepted. Each one is read without running code
from the file. skops's trusted-type list is not widened for any of them.

| `artifact_format` | File | Models | How the server reads it |
|---|---|---|---|
| `skops` | `model.skops` | scikit-learn estimators that skops trusts by default; in practice `LogisticRegression` and other linear models | `skops.io.load(path, trusted=[])`; `skops.io.get_untrusted_types` must return an empty list |
| `phishguard_tree_json` | `model.json` | scikit-learn `DecisionTreeClassifier`, `RandomForestClassifier`, `ExtraTreesClassifier`, `GradientBoostingClassifier` (binary) | plain JSON numbers read by PhishGuard's own code; scikit-learn is not imported |
| `xgboost_json` | `model.json` | XGBoost `XGBClassifier` or `Booster`, `booster="gbtree"`, `objective="binary:logistic"` | structure checked first (below), then loaded from bytes with XGBoost's own JSON reader |
| `xgboost_char_stack` | `model.json` | XGBoost on the 63 features plus `char_model_score`, the score of a character CNN stored in the same file (see `providers/char_model.py`). 64 `feature_names`; verification samples carry 64 values | the XGBoost part is checked as above, the CNN must reproduce its own samples |

Not supported: pickle and joblib in any form, XGBoost binary or UBJSON files,
`HistGradientBoostingClassifier` (use XGBoost instead), LightGBM, CatBoost,
pipelines, custom classes and `FunctionTransformer` with your own function.

For every format the model must take as many inputs as its manifest's
`feature_names` (63, or 35 for schema 1.0.0) and return the probability of
class 1 (phishing). For skops, `n_features_in_` equals that count, `classes_` is `[0, 1]`,
and `predict_proba` returns two probabilities per row.

**Tree JSON.** Export with `phishguard_detection.providers.tree_export.export_sklearn_tree_model(model, X_check, path)`.
The file holds, per tree, `children_left`, `children_right`, `feature`,
`threshold` and `value`. The server refuses a file when:

- a child index does not point to a later node (so a tree cannot loop), or a
  split feature is outside the model's feature range (0-62, or 0-34);
- a threshold or value is not a finite number, or a forest leaf probability is
  outside 0-1;
- `feature_names` differ from the schema, or `kind` is not one of
  `decision_tree`, `random_forest`, `extra_trees`, `gradient_boosting`;
- it has more than 5,000 trees or 5,000,000 nodes.

Inputs are cast to 32-bit floats before comparing with thresholds, as
scikit-learn does.

**XGBoost JSON.** Save with `booster.save_model("model.json")` or use
`tree_export.export_xgboost_model`. Before XGBoost reads the file, the server
checks that it is JSON (not binary), that `objective` is `binary:logistic`,
`booster` is `gbtree`, `num_feature` equals the number of `feature_names`, it has one output, `feature_names`
equal the schema in order, and it has 1 to 20,000 trees. It runs with one
thread per prediction, behind a lock. The server uses `xgboost-cpu` 3.4.1; the
model must be saved by XGBoost 2.0 or later.

Server versions for training: scikit-learn 1.10.0, skops 0.16.0, numpy 2.5.5,
scipy 1.18.1, xgboost-cpu 3.4.1, Python 3.12 (see `KIT_MANIFEST.json`). On
macOS, where `xgboost-cpu` has no wheel, install `xgboost==3.4.1`.

## 4. Artifact directory

```
<model_id>/
  manifest.json
  model.skops   or   model.json
```

- `<model_id>` matches `^[a-z0-9][a-z0-9._-]{0,63}$` and equals the manifest's
  `model_id`.
- The artifact file must end in `.skops` for `skops` and `.json` for the other
  two formats. Pickle and joblib files are refused whatever their extension.
- The artifact is at most 256 MB.
- No symbolic links, and the artifact file name is a plain name inside the
  directory.

## 5. manifest.json

| Field | Type | Rule |
|---|---|---|
| `format_version` | int | must be `1` |
| `model_id` | string | as above; equals the directory name |
| `model_version` | string | your version, for example `1.0.0` |
| `algorithm` | string | fully qualified class name, for example `xgboost.XGBClassifier` |
| `artifact_format` | string | `skops`, `phishguard_tree_json`, `xgboost_json` or `xgboost_char_stack`. Optional only for `.skops` files (then `skops`) |
| `artifact_file` | string | `model.skops` or `model.json` |
| `artifact_sha256` | string | lower-case hex SHA-256 of the artifact; checked on every load, on the same bytes that are parsed |
| `feature_schema_version` | string | same major version as the server (`1.x.x`) |
| `feature_names` | list of 63 (or 35) strings | exactly the names above, in order |
| `training_date` | string | ISO-8601 date (`2027-01-15`) or date-time |
| `dataset_provenance` | string | at least 10 characters: sources, licences, date ranges |
| `metrics` | object | `precision`, `recall`, `f1`, `false_positive_rate`, each a number from 0 to 1, measured once on the held-out test split |
| `evaluation_methodology` | string | at least 20 characters: split, test size and balance, leakage controls, how the threshold was chosen |
| `decision_threshold` | number | optional, strictly between 0 and 1, default 0.5. Sets the verdict's `prediction` label only |
| `verification_samples` | list | required for the two JSON formats, optional for skops; at most 500 items of `{"features": [63 or 35 numbers], "probability": p}` |
| `recommended_thresholds` | object | optional: `{"suspicious": s, "high": h, "selected_on": "...", "method": "..."}` with `0 < s < h < 1` |

**Verification samples.** The server recomputes every sample with the loaded
model at registration and at activation. If any result differs from the stored
probability by more than 0.000001, the model is refused with "the model does
not behave as trained". This catches a file that was edited and re-hashed, and
a model that loads differently on the server than where it was trained. Take
the samples from held-out rows (the kit takes 25 from the test split).

**Recommended thresholds** are shown on the console's Models page as a
suggestion. They are never applied automatically; the administrator sets the
model thresholds in Settings.

A model with valid integrity but missing or out-of-range metrics, methodology
or provenance can be registered but **cannot be activated**.
`scripts/make_manifest.py` writes a correct manifest and never fills in
metrics itself. `examples/manifest.example.json` shows the shape.

## 6. Output and how the server uses it

| Item | Value |
|---|---|
| Score | probability of class 1 × 100, 0–100, reported as `score_type: "model_probability"` |
| Risk levels | low below 50, suspicious from 50, high from 80 (defaults; editable in Settings → model thresholds) |
| Prediction label | `phishing` when the class-1 probability is at or above the manifest's `decision_threshold`, otherwise `benign`. The label is informational; the action (allow, warn, block) follows the risk level and policy |
| Relationship to rules | the model replaces the heuristic provider while active; the scores are not combined |
| Policy | administrator block and allow rules and threat-feed matches are applied after the model and always win |
| Verdict fields | `detection_mode: "trained_model"`, `model_version` (`<model_id>@<model_version>`), `explanation_method` |
| Failure | if the model fails to load, its SHA-256 no longer matches or a verification sample differs, the server uses heuristic rules and shows the reason |

## 7. Explainability

Every supported format gives reasons specific to the link. Up to six reasons
with non-zero contribution are shown per verdict.

| Format | `explanation_method` | Contribution per feature | Units |
|---|---|---|---|
| `skops` linear model | `linear_contribution` | `coef_[0][i] × vector[i]` | log-odds |
| `phishguard_tree_json`, forests | `tree_path_contribution` | Saabas path contribution: the change in the node's phishing probability at each split this link passes, credited to the split's feature, averaged over trees | probability |
| `phishguard_tree_json`, gradient boosting | `tree_path_contribution` | the same, on the trees' log-odds values, times the learning rate | log-odds |
| `xgboost_json`, `xgboost_char_stack` | `tree_shap` | XGBoost's exact TreeSHAP values (`pred_contribs`); the stacked model has 64 inputs | log-odds |

In each case the contributions plus a bias add up to the model's output for that
link, and the test suite checks this. Path contributions are not SHAP values:
they depend on split order and can credit a feature that interacts with another.
`shap_tree` (with the optional `shap` package) and `global_importance` remain
for skops models that have them, but no skops tree model loads under the
trusted-type list, so in practice they are not used.

## 8. Registration and activation

| Step | Console | API (admin) | CLI (backend container) |
|---|---|---|---|
| Copy | — | — | `docker compose cp ./<id> backend:/data/models/<id>` |
| Register | Models and metrics → Scan for models | `POST /api/v1/models/scan` | `phishguard register-models` |
| Inspect | Models page (shows format, explanation method, recommended thresholds) | `GET /api/v1/models`, `GET /api/v1/models/status` | — |
| Activate | tick the confirmation, Activate | `POST /api/v1/models/{id}/activate` with `{"confirm": true}` | — |
| Roll back | Roll back | `POST /api/v1/models/{id}/rollback` | — |
| Heuristics only | Use heuristic rules | `POST /api/v1/models/deactivate` | — |

`GET /api/v1/models` gains three fields per model, `artifact_format`,
`explanation_method` and `recommended_thresholds`; nothing was removed or
renamed. Activation errors: `400 confirmation_required`, `422 model_invalid`,
`422 metrics_required`, `409 already_active`. Activation, rollback and
deactivation clear cached verdicts on the server and, at their next check or
rule sync, in every browser extension. All are recorded in the audit log.
Apart from the recommended shipped model, which a fresh install turns on in
warnings-only mode, a model is never activated automatically.

## 9. Retraining

- Export: console Retraining → Prepare dataset, or `phishguard export-dataset`.
  Columns `sample_id, source, label` and the 63 features; approved feedback
  only; optional threat-feed rows computed from sanitised URLs.
- Built-in retraining: `phishguard retrain` on the server's command line trains
  from approved feedback, enabled feeds and an optional base dataset (`label`,
  optional `registrable_domain` and `source`, the 63 features), registers the
  model under a new id and never activates it. The web service never trains.
  - `--algorithm`: `logistic_regression` (skops), `random_forest`,
    `extra_trees`, `gradient_boosting` (tree JSON) or `xgboost` (XGBoost JSON).
  - Rows are split by registrable domain into train, validation (`--val-size`,
    default 0.2) and test (`--test-size`, default 0.2).
  - The decision threshold is the best F1 on validation unless `--threshold`
    is given. Recommended thresholds are the lowest scores whose validation
    false-positive rate is at most `--suspicious-fpr` (0.05) and `--high-fpr`
    (0.01).
  - The test split is scored once, by source and by URL shape, and those are
    the manifest's metrics.
- Every retrain produces a new model directory with a new `model_id` and goes
  through registration and activation again.

## 10. Versioning

- The server and the kit share `FEATURE_SCHEMA_VERSION`. Any change in feature
  names, order, meaning, brand list or keyword list bumps it.
- A different major version, or any difference in `feature_names`, makes the
  model incompatible: it cannot be activated, and an active one falls back to
  heuristics.
- After a bump, rebuild the kit from the server repository and retrain.
