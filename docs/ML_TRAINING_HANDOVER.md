# ML training handover

This is for whoever trains PhishGuard models. Until an administrator activates
a model, every verdict comes from heuristic rules and the console says
**"Not trained — heuristic protection active."** The install ships
`lr-baseline-v1`, registered but not active (see
[Model integration](MODEL_INTEGRATION.md)). This page gives the exact contract a
model must meet to be loaded by the server.

**For training, use the ML training kit.** `ML_TRAINING_KIT.zip` holds the
server's own feature code (copied unchanged and checked by a parity test),
pinned dependencies, scripts for featurising, training, writing the manifest and
verifying the artifact, a Kaggle CPU notebook, and its own detailed
`ML_TRAINING_HANDOVER.md` and `MODEL_INTEGRATION_SPEC.md`. Build it with:

```bash
pip install ./detection
python scripts/build_ml_training_kit.py --out dist/ML_TRAINING_KIT.zip
```

The kit's sources are in `ml_training_kit/`. This page stays as the summary for
people working on the server.

## Train on the address the extension sends

The browser extension removes the `#fragment` and any `user:password@` before it
asks the server, uses the browser's normalised form of the address (lower-case
punycode host, no default port) and checks the destination of known redirect
wrappers instead of the wrapper. So, for checks from the extension,
`has_credentials` is always 0 and length and entropy features exclude the
fragment. Featurise training URLs in the same form: the kit's `featurize.py`
does this by default. `phishguard-pipeline featurise` below uses URLs as given.

## The contract in one paragraph

A binary classifier trained on vectors of **63 floats in the order below**
(feature schema **1.1.0**; a model trained on the first 35 under schema 1.0.0
still loads), where **1 = phishing** and **0 = legitimate**, saved
in one of three formats: a scikit-learn linear model saved with **skops**
(`model.skops`), a scikit-learn tree model exported to **PhishGuard tree JSON**
(`model.json`), or an **XGBoost** model in XGBoost's own JSON (`model.json`).
Next to it, a `manifest.json` records the format, the schema, the exact feature
names, the file's SHA-256, verification samples, provenance and held-out
metrics. The kit's `MODEL_INTEGRATION_SPEC.md` has every rule.

## Feature schema 1.1.0

Source of truth: `detection/phishguard_detection/schema.py`
(`FEATURE_NAMES`, `FEATURE_SCHEMA_VERSION`). Print it as JSON with
`phishguard-pipeline schema` or `GET /api/v1/models/schema`, or download it from
the console's Models page.

Vector rules:

- Exactly 63 values (35 for a schema 1.0.0 model), in index order. The server builds it with
  `FeatureSet.vector`: `[float(values[name]) for name in FEATURE_NAMES]`.
- Booleans are `1.0` / `0.0`. Integers become floats. No missing values: every
  feature is always computed.
- Features come from the URL string only. Nothing is fetched (no DNS, WHOIS,
  page content or certificate data).
- `brand_lookalike_distance` is 10 when no brand is within range, so it is not a
  plain distance; tree models handle this, linear models may need care.
- The brand list (`detection/phishguard_detection/data/brands.json`) and keyword
  lists are part of the schema's behaviour. Changing them changes feature values
  for the same URL; do that only with a schema version bump.

| Index | Name | Type | Encoding in the vector | Meaning |
| --- | --- | --- | --- | --- |
| 0 | `url_length` | int | integer as float | Length of the full submitted URL in characters (after control characters are stripped). |
| 1 | `hostname_length` | int | integer as float | Length of the ASCII (punycode) hostname. |
| 2 | `path_length` | int | integer as float | Length of the path component. |
| 3 | `query_length` | int | integer as float | Length of the query string (without '?'). |
| 4 | `subdomain_count` | int | integer as float | Number of labels in front of the registrable domain. |
| 5 | `digit_count` | int | integer as float | Number of ASCII digits in the URL. |
| 6 | `special_char_count` | int | integer as float | Number of characters that are not letters, digits or one of / : . ? = &. |
| 7 | `hyphen_count` | int | integer as float | Number of '-' characters in the hostname. |
| 8 | `url_entropy` | float | float | Shannon entropy (bits per character) of the full URL. |
| 9 | `hostname_entropy` | float | float | Shannon entropy (bits per character) of the hostname. |
| 10 | `suspicious_keyword_count` | int | integer as float | Number of distinct suspicious keywords (login, verify, ...) in host, path and query. |
| 11 | `has_ip_host` | bool | 1.0 true, 0.0 false | Hostname is an IPv4 or IPv6 address. |
| 12 | `ip_obfuscated` | bool | 1.0 true, 0.0 false | IPv4 host written in decimal/octal/hex or shortened notation. |
| 13 | `is_ipv6_host` | bool | 1.0 true, 0.0 false | Hostname is an IPv6 literal. |
| 14 | `punycode_label_count` | int | integer as float | Number of hostname labels encoded as punycode (xn--). |
| 15 | `has_non_ascii_host` | bool | 1.0 true, 0.0 false | Unicode form of the hostname contains non-ASCII characters. |
| 16 | `mixed_script_host` | bool | 1.0 true, 0.0 false | A single hostname label mixes letters from more than one script (e.g. Latin and Cyrillic). |
| 17 | `uses_https` | bool | 1.0 true, 0.0 false | URL scheme is https. |
| 18 | `tld_is_high_abuse` | bool | 1.0 true, 0.0 false | Top-level domain is on a short list of TLDs frequently abused for phishing. Weak signal on its own. |
| 19 | `tld_length` | int | integer as float | Length of the public suffix (e.g. 'co.uk' = 5). |
| 20 | `registrable_domain_length` | int | integer as float | Length of the registrable domain (eTLD+1). |
| 21 | `has_nonstandard_port` | bool | 1.0 true, 0.0 false | An explicit port other than 80/443 is used. |
| 22 | `percent_encoded_count` | int | integer as float | Number of %XX escape sequences in the URL. |
| 23 | `has_double_encoding` | bool | 1.0 true, 0.0 false | URL contains percent-encoded percent signs (%25XX). |
| 24 | `has_credentials` | bool | 1.0 true, 0.0 false | URL contains userinfo (user[:password]@) before the host. |
| 25 | `brand_in_subdomain` | bool | 1.0 true, 0.0 false | A known brand name appears as a subdomain label of a domain the brand does not own. |
| 26 | `brand_in_registrable_label` | bool | 1.0 true, 0.0 false | A known brand name is embedded in the registrable domain label of a domain the brand does not own. |
| 27 | `brand_in_path` | bool | 1.0 true, 0.0 false | A known brand name appears in the path or query of a domain the brand does not own. |
| 28 | `brand_lookalike_distance` | int | integer as float | Smallest Damerau-Levenshtein distance between the registrable label and a brand name (10 = no brand within range). |
| 29 | `brand_homoglyph_match` | bool | 1.0 true, 0.0 false | After mapping look-alike characters (0->o, rn->m, Cyrillic a->a ...) the label equals a brand name but the domain is not the brand's. |
| 30 | `is_trusted_brand_domain` | bool | 1.0 true, 0.0 false | Registrable domain is one of the official domains in the brand list. |
| 31 | `path_depth` | int | integer as float | Number of non-empty path segments. |
| 32 | `query_param_count` | int | integer as float | Number of query parameters. |
| 33 | `has_embedded_url` | bool | 1.0 true, 0.0 false | Query or path contains another http(s) URL (possible redirect). |
| 34 | `is_url_shortener` | bool | 1.0 true, 0.0 false | Registrable domain is a known URL shortening service. |
| 35 | `host_digit_count` | int | integer as float | Number of ASCII digits in the hostname. |
| 36 | `has_www` | bool | 1.0 true, 0.0 false | Hostname starts with 'www.'. |
| 37 | `longest_host_label` | int | integer as float | Length of the longest dot-separated label of the hostname. |
| 38 | `registrable_label_digit_ratio` | float | float | Share of digits in the registrable domain label (e.g. 'shop24' in shop24.com). |
| 39 | `host_max_consonant_run` | int | integer as float | Longest run of consecutive consonant letters in the hostname (random-looking names have long runs). |
| 40 | `host_vowel_ratio` | float | float | Share of vowels among the letters of the hostname. |
| 41 | `subdomain_length` | int | integer as float | Length of the part of the hostname in front of the registrable domain. |
| 42 | `host_numeric_label` | bool | 1.0 true, 0.0 false | A hostname label in front of the public suffix consists only of digits (not an IP address). |
| 43 | `keyword_in_host` | int | integer as float | Number of distinct suspicious keywords in the hostname. |
| 44 | `keyword_in_path` | int | integer as float | Number of distinct suspicious keywords in the decoded path. |
| 45 | `keyword_in_query` | int | integer as float | Number of distinct suspicious keywords in the decoded query. |
| 46 | `host_keyword_with_hyphen` | bool | 1.0 true, 0.0 false | The hostname contains a hyphen and a suspicious keyword (e.g. secure-login.example). |
| 47 | `tld_risk_score` | float | float | Phishing log-odds of the generic top-level domain from data/tld_risk.json; 0 for country-code, rare and unlisted TLDs. |
| 48 | `on_shared_hosting_platform` | bool | 1.0 true, 0.0 false | Hostname is a subdomain of a free or shared hosting platform where anyone can publish (data/hosting_platforms.json). |
| 49 | `path_script_or_archive_ext` | bool | 1.0 true, 0.0 false | The last path segment ends in .php, .asp, .aspx, .jsp, .cgi, .exe or .zip. |
| 50 | `path_html_ext` | bool | 1.0 true, 0.0 false | The last path segment ends in .htm or .html. |
| 51 | `path_has_wordpress_dir` | bool | 1.0 true, 0.0 false | The path contains a WordPress directory such as /wp-content/ or /wp-admin/ (often seen on compromised sites). |
| 52 | `path_token_count` | int | integer as float | Number of words in the path, split on / - _ . = & ?. |
| 53 | `longest_path_token` | int | integer as float | Length of the longest word in the path. |
| 54 | `path_digit_ratio` | float | float | Share of digits among the characters of the path. |
| 55 | `path_random_token` | bool | 1.0 true, 0.0 false | The path contains a random-looking word: 12+ characters with at least 2 digits and 4 letters. |
| 56 | `path_double_slash` | bool | 1.0 true, 0.0 false | The path contains '//'. |
| 57 | `path_ends_slash` | bool | 1.0 true, 0.0 false | The path ends with '/'. |
| 58 | `filename_length` | int | integer as float | Length of the last path segment. |
| 59 | `path_upper_count` | int | integer as float | Number of upper-case letters in the path. |
| 60 | `longest_query_value` | int | integer as float | Length of the longest query parameter value. |
| 61 | `query_base64_like` | bool | 1.0 true, 0.0 false | The query contains a 24+ character run of base64-style characters (often an encoded e-mail address or token). |
| 62 | `has_email_address` | bool | 1.0 true, 0.0 false | The decoded path or query contains an e-mail address. |

## Producing training data

Use the production feature extractor, never a reimplementation, so training and
serving see identical values.

```bash
pip install ./detection ./model_pipeline     # add ./detection[ml,xgboost] for scikit-learn, skops and XGBoost
phishguard-pipeline featurise labelled_urls.csv features.csv
```

- Input CSV: columns `url,label`, label `0` (legitimate) or `1` (phishing).
- Output CSV: `label` then the 63 features in schema order. Unparseable URLs are
  skipped and counted.

PhishGuard can also export what it has learned in operation (console:
**Retraining → Prepare dataset**, or `phishguard export-dataset`):

- columns `sample_id, source, label, <63 features>`, plus a `.json` file with
  the schema version, feature names, label meaning and counts;
- **only administrator-approved** false-positive (label 0) and false-negative
  (label 1) reports; pending and rejected reports are never included;
- optionally URLs from enabled threat feeds (label 1). These are computed from
  the **sanitised** URL (query values replaced by `[redacted]`), so their
  query-related features (`url_length`, `query_length`, `digit_count`,
  `url_entropy`, `percent_encoded_count` and similar) differ from what the server
  computes on the full URL at check time. Weight them with care or recompute from
  original feed data you are licensed to use.

These exports are small and biased (they are corrections, not a sample of
traffic). A first model needs an external labelled corpus whose licence allows
the use. Record its origin in the manifest.

## Evaluation that the manifest must carry

The server refuses to activate a model unless the manifest has `precision`,
`recall`, `f1` and `false_positive_rate`, each a number between 0 and 1,
`evaluation_methodology` of at least 20 characters and `dataset_provenance` of
at least 10. PhishGuard does not compute or check these numbers; the console
labels them "manifest supplied by the training pipeline (not computed by
PhishGuard)". Please make them honest:

- Measure on a held-out set that was never used for training or tuning.
- Split by time (train on older, test on newer) and by registrable domain, so the
  same site does not appear on both sides.
- Report the class balance of the test set. Precision at the deployed threshold
  matters more than accuracy, because false positives block real work.
- Report the false positive rate on a set of legitimate business URLs
  (webmail, SaaS logins, banks the customer uses), since those share many
  "phishing-like" features.
- Score the model on another source than the training data, especially
  legitimate links with paths and query strings, with
  `scripts/evaluate_model.py`. `lr-baseline-v1` had a 0.003 false-positive rate
  on held-out PhiUSIIL sites and warned on every legitimate deep link in an
  independent set, because PhiUSIIL's legitimate URLs are home pages.
  `lr-multisource-v2` (round 4, not shipped) dropped the path and length
  features and lost most of its recall instead.
- Choose thresholds on a validation split, report test results by source and by
  URL shape, and run the kit's `audit_dataset.py` before training.

## Manifest

```json
{
  "format_version": 1,
  "model_id": "xgb-2027-01",
  "model_version": "1.0.0",
  "algorithm": "xgboost.XGBClassifier",
  "artifact_format": "xgboost_json",
  "artifact_file": "model.json",
  "artifact_sha256": "<sha256 of model.json>",
  "feature_schema_version": "1.0.0",
  "feature_names": ["url_length", "hostname_length", "...all 63 in order..."],
  "training_date": "2027-01-15",
  "dataset_provenance": "Where every training and test sample came from, licences, dates",
  "metrics": {"precision": 0.0, "recall": 0.0, "f1": 0.0, "false_positive_rate": 0.0},
  "evaluation_methodology": "Split strategy, validation and test sizes, class balance, leakage controls, how thresholds were chosen",
  "decision_threshold": 0.5,
  "recommended_thresholds": {"suspicious": 0.0, "high": 0.0, "selected_on": "validation", "method": "..."},
  "verification_samples": [{"features": ["...63 numbers..."], "probability": 0.0}]
}
```

The values above are placeholders. The kit's `make_manifest.py` writes the whole
manifest from a training run, and `verify_artifact.py` runs the server's checks.
`phishguard-pipeline manifest` and `phishguard-pipeline check` still work for
skops models only.

Rules the server enforces:

- `model_id`: lower-case letters, digits, `.`, `_`, `-`, up to 64 characters;
  it is also the directory name.
- `artifact_format` is `skops` (file ends in `.skops`), `phishguard_tree_json`
  or `xgboost_json` (file ends in `.json`). Pickle and joblib are refused,
  whatever the extension, and so are XGBoost binary files.
- skops artifacts must load with skops' **default trusted types** only. That
  list was not widened: skops refuses scikit-learn's internal tree object, which
  is why tree models use the tree JSON format instead.
- Tree JSON is read as plain numbers by PhishGuard's own code: child indexes
  must point forward, split features must be 0-34, values finite, at most 5,000
  trees and 5,000,000 nodes.
- XGBoost JSON is checked before XGBoost reads it: `binary:logistic`, `gbtree`,
  the schema's features (63, or 35 for 1.0.0) named as the schema, one output, at most 20,000 trees.
- The two JSON formats need `verification_samples` (up to 500). The server
  recomputes them at registration, at activation and on every load, and refuses
  the model if any differs by more than 0.000001.
- Maximum artifact size 256 MB.
- Major schema version and the exact feature list must match the server.

## Example: train and save

The kit's `train_example.py` does this, with a train/validation/test split by
site. In short:

```python
import numpy as np, pandas as pd, xgboost as xgb
from pathlib import Path
from phishguard_detection.schema import FEATURE_NAMES
from phishguard_detection.providers.tree_export import export_xgboost_model

df = pd.read_csv("features.csv")
X, y = df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64), df["label"].to_numpy()
clf = xgb.XGBClassifier(n_estimators=400, max_depth=6, objective="binary:logistic").fit(X, y)
samples = export_xgboost_model(clf, X[:1000], Path("xgb-2027-01/model.json"))
```

`export_sklearn_tree_model` does the same for scikit-learn forests and gradient
boosting. This is an illustration of the format, not a recommended model or a
measured result.

## How the server uses the model

- Score: the model's probability for class 1 × 100, reported as
  `model_probability`.
- Risk: suspicious at ≥ 50, high at ≥ 80 by default (Settings → model thresholds).
  The manifest's `decision_threshold` sets only the verdict's prediction label.
  `recommended_thresholds` are shown on the Models page and never applied.
- Explanations, specific to each link: coefficient × value for linear models
  (`linear_contribution`); path contributions for tree JSON models
  (`tree_path_contribution`); XGBoost's TreeSHAP values for XGBoost
  (`tree_shap`). In each case the contributions plus a bias add up to the
  model's output.
- Policy still applies on top: admin block rules and threat-feed matches win
  over the model.

## Register, activate, roll back

1. Copy the model directory into the server's models directory
   (`/data/models/<model_id>/` in the backend container):

   ```bash
   docker compose cp ./xgb-2027-01 backend:/data/models/xgb-2027-01
   ```

2. Console → **Models and metrics → Scan for models** (or
   `docker compose exec backend phishguard register-models`). The scan validates
   the manifest, the hash and the schema, loads the model once and recomputes the
   verification samples. Problems are
   listed per model.
3. Review the metrics and methodology, tick the confirmation and choose
   **Activate**. The previous active model is remembered. All cached decisions
   are invalidated.
4. **Roll back** returns to the previously active model (if it still validates),
   or to heuristic rules. **Use heuristic rules** deactivates every model.

If the active model file changes or fails to load, the server logs the error,
falls back to heuristic rules and shows the reason in the console status.

## When the schema has to change

1. Change `schema.py` and the extractor together and bump
   `FEATURE_SCHEMA_VERSION` (major for any change in names, order or meaning).
2. Existing models then show as incompatible and cannot be activated; the active
   one falls back to heuristics.
3. Re-export datasets and retrain on the new schema.
