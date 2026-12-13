# Model integration specification

Feature schema **1.0.0**, manifest format **1**. This is the contract between a
trained model and the PhishGuard server. The server enforces every "must"
below; `scripts/verify_artifact.py` runs the same checks with the server's own
code. Background and advice are in [ML_TRAINING_HANDOVER.md](ML_TRAINING_HANDOVER.md).

## 1. Input

The model receives one row: a Python list of **35 floats** in the order of the
table below. The server builds it as

```python
vector = [float(features.values[name]) for name in FEATURE_NAMES]
model.predict_proba([vector])
```

| Rule | Value |
|---|---|
| Length | 35 |
| Element type | float (float64) |
| Integer features | the integer as a float |
| Boolean features | 1.0 true, 0.0 false |
| Missing values | none: every feature is always computed |
| Source | the URL text only, in the form the extension sends (no fragment, no userinfo, lower-case punycode host, no default port); nothing is fetched |
| Column names | none: train on a numpy array, not a DataFrame |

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

The machine-readable version is `feature_schema.json`. The only valid way to
compute these values is the kit's `phishguard_detection` package.

## 2. Labels

| Label | Meaning |
|---|---|
| 1 | phishing |
| 0 | legitimate |

## 3. The model object

The artifact must hold one scikit-learn classifier such that:

- it was saved with `skops.io.dump` and loads with `skops.io.load(path, trusted=[])`,
  that is, `skops.io.get_untrusted_types(file=path)` returns an empty list.
  Only scikit-learn estimators and numpy and scipy containers are trusted.
  Custom classes, lambdas, `FunctionTransformer` with your own function, and
  third-party estimators (XGBoost, LightGBM, CatBoost) fail to load;
- `n_features_in_` is 35;
- `classes_` contains `1` (it should be exactly `[0, 1]`);
- it has `predict_proba`, returning one row of two probabilities for one input
  row.

Saved with the server's versions: scikit-learn 1.10.0, skops 0.16.0, numpy
2.5.5, scipy 1.18.1, on Python 3.12 (see `KIT_MANIFEST.json`).

## 4. Artifact directory

```
<model_id>/
  manifest.json
  model.skops
```

- `<model_id>` matches `^[a-z0-9][a-z0-9._-]{0,63}$` and equals the manifest's
  `model_id`.
- Only `.skops` artifacts are accepted. Pickle and joblib files are refused
  whatever their extension.
- `model.skops` is at most 256 MB.
- No symbolic links, and the artifact file name is a plain name inside the
  directory.

## 5. manifest.json

| Field | Type | Rule |
|---|---|---|
| `format_version` | int | must be `1` |
| `model_id` | string | as above; equals the directory name |
| `model_version` | string | your version, for example `1.0.0` |
| `algorithm` | string | fully qualified class name, for example `sklearn.ensemble.RandomForestClassifier` |
| `artifact_file` | string | `model.skops` |
| `artifact_sha256` | string | lower-case hex SHA-256 of the artifact; checked on every load |
| `feature_schema_version` | string | same major version as the server (`1.x.x`) |
| `feature_names` | list of 35 strings | exactly the names above, in order |
| `training_date` | string | ISO-8601 date (`2027-01-15`) or date-time |
| `dataset_provenance` | string | at least 10 characters: sources, licences, date ranges |
| `metrics` | object | `precision`, `recall`, `f1`, `false_positive_rate`, each a number from 0 to 1, measured on held-out data |
| `evaluation_methodology` | string | at least 20 characters: split, test size and balance, leakage controls, threshold |
| `decision_threshold` | number | optional, strictly between 0 and 1, default 0.5. Sets the verdict's `prediction` label only; the console's model thresholds set the risk level and so the action |

A model with valid integrity but missing or out-of-range metrics, methodology
or provenance can be registered but **cannot be activated**.
`scripts/make_manifest.py` writes a correct manifest and never fills in
metrics itself. `examples/manifest.example.json` shows the shape.

## 6. Output and how the server uses it

| Item | Value |
|---|---|
| Score | `predict_proba([vector])[0][index of class 1] × 100`, 0–100, reported as `score_type: "model_probability"` |
| Risk levels | low below 50, suspicious from 50, high from 80 (defaults; editable in Settings → model thresholds) |
| Prediction label | `phishing` when the class-1 probability is at or above the manifest's `decision_threshold`, otherwise `benign`. The label is informational; the action (allow, warn, block) follows the risk level and policy |
| Relationship to rules | the model replaces the heuristic provider while active; the scores are not combined |
| Policy | administrator block and allow rules and threat-feed matches are applied after the model and always win |
| Verdict fields | `detection_mode: "trained_model"`, `model_version` (`<model_id>@<model_version>`), `explanation_method` |
| Failure | if the model fails to load or its SHA-256 no longer matches, the server uses heuristic rules and shows the reason |

## 7. Explainability

The server chooses the explanation method from the loaded model. Up to six
reasons with non-zero contribution are shown per verdict.

| Condition | `explanation_method` | Contribution per feature |
|---|---|---|
| `shap` installed on the server and the model has `estimators_` or `tree_` | `shap_tree` | SHAP value for class 1 for this URL |
| model has `coef_` | `linear_contribution` | `coef_[0][i] × vector[i]` |
| model has `feature_importances_` | `global_importance` | the model's global importance, labelled as not specific to the link |
| otherwise | `none` | no model reasons |

`shap` is not installed in the default server image; the administrator adds the
`detection[explain]` extra to enable `shap_tree`. Requirement: a model handed
over for production should give `shap_tree` (with `shap` enabled) or
`linear_contribution`, so that users see a reason for each warning. Say in the
handover note if it does not.

## 8. Registration and activation

| Step | Console | API (admin) | CLI (backend container) |
|---|---|---|---|
| Copy | — | — | `docker compose cp ./<id> backend:/data/models/<id>` |
| Register | Models and metrics → Scan for models | `POST /api/v1/models/scan` | `phishguard register-models` |
| Inspect | Models page | `GET /api/v1/models`, `GET /api/v1/models/status` | — |
| Activate | tick the confirmation, Activate | `POST /api/v1/models/{id}/activate` with `{"confirm": true}` | — |
| Roll back | Roll back | `POST /api/v1/models/{id}/rollback` | — |
| Heuristics only | Use heuristic rules | `POST /api/v1/models/deactivate` | — |

Activation errors: `400 confirmation_required`, `422 model_invalid`,
`422 metrics_required`, `409 already_active`. Activation, rollback and
deactivation clear cached verdicts on the server and, at their next check or
rule sync, in every browser extension. All are recorded in the audit log. A
model is never activated automatically.

## 9. Retraining

- Export: console Retraining → Prepare dataset, or `phishguard export-dataset`.
  Columns `sample_id, source, label` and the 35 features; approved feedback
  only; optional threat-feed rows computed from sanitised URLs.
- Built-in retraining: `phishguard retrain` on the server's command line trains
  a logistic regression from approved feedback, enabled feeds and an optional
  base dataset (`label`, optional `registrable_domain`, the 35 features), and
  registers it under a new id without activating it. The web service never
  trains.
- Every retrain produces a new model directory with a new `model_id` and goes
  through registration and activation again.

## 10. Versioning

- The server and the kit share `FEATURE_SCHEMA_VERSION`. Any change in feature
  names, order, meaning, brand list or keyword list bumps it.
- A different major version, or any difference in `feature_names`, makes the
  model incompatible: it cannot be activated, and an active one falls back to
  heuristics.
- After a bump, rebuild the kit from the server repository and retrain.
