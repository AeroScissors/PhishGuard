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

A binary scikit-learn classifier with `predict_proba`, trained on vectors of
**35 floats in the order below** (feature schema **1.0.0**), with
`classes_ == [0, 1]` where **1 = phishing** and **0 = legitimate**, saved with
**skops** as `model.skops`, next to a `manifest.json` that records the schema,
the exact feature names, the file's SHA-256, provenance and held-out metrics.

## Feature schema 1.0.0

Source of truth: `detection/phishguard_detection/schema.py`
(`FEATURE_NAMES`, `FEATURE_SCHEMA_VERSION`). Print it as JSON with
`phishguard-pipeline schema` or `GET /api/v1/models/schema`, or download it from
the console's Models page.

Vector rules:

- Exactly 35 values, in index order. The server builds it with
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

## Producing training data

Use the production feature extractor, never a reimplementation, so training and
serving see identical values.

```bash
pip install ./detection ./model_pipeline     # add ./detection[ml] for scikit-learn and skops
phishguard-pipeline featurise labelled_urls.csv features.csv
```

- Input CSV: columns `url,label`, label `0` (legitimate) or `1` (phishing).
- Output CSV: `label` then the 35 features in schema order. Unparseable URLs are
  skipped and counted.

PhishGuard can also export what it has learned in operation (console:
**Retraining → Prepare dataset**, or `phishguard export-dataset`):

- columns `sample_id, source, label, <35 features>`, plus a `.json` file with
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

## Manifest

```json
{
  "format_version": 1,
  "model_id": "rf-2027-01",
  "model_version": "1.0.0",
  "algorithm": "sklearn.ensemble.RandomForestClassifier",
  "artifact_file": "model.skops",
  "artifact_sha256": "<sha256 of model.skops>",
  "feature_schema_version": "1.0.0",
  "feature_names": ["url_length", "hostname_length", "...all 35 in order..."],
  "training_date": "2027-01-15",
  "dataset_provenance": "Where every training and test sample came from, licences, dates",
  "metrics": {"precision": 0.0, "recall": 0.0, "f1": 0.0, "false_positive_rate": 0.0},
  "evaluation_methodology": "Split strategy, test size, class balance, leakage controls",
  "decision_threshold": 0.5
}
```

The values above are placeholders. `phishguard-pipeline manifest` fills
`artifact_sha256` and `feature_names` for you:

```bash
phishguard-pipeline manifest ./rf-2027-01 \
  --model-id rf-2027-01 --model-version 1.0.0 \
  --algorithm sklearn.ensemble.RandomForestClassifier --training-date 2027-01-15 \
  --provenance "..." --methodology "..." \
  --metrics '{"precision": ..., "recall": ..., "f1": ..., "false_positive_rate": ...}'
phishguard-pipeline check ./rf-2027-01      # same checks the server runs
```

Rules the server enforces:

- `model_id`: lower-case letters, digits, `.`, `_`, `-`, up to 64 characters;
  it is also the directory name.
- Only `.skops` artifacts. Pickle and joblib are refused, whatever the extension.
- The artifact must load with skops' **default trusted types** only (scikit-learn
  estimators, numpy and scipy containers). Custom classes, lambdas or
  third-party estimators (XGBoost, LightGBM) will not load. Use scikit-learn
  estimators, or add a provider for another library (see
  [MODEL_INTEGRATION.md](MODEL_INTEGRATION.md)).
- Maximum artifact size 256 MB.
- The model must expose `predict_proba` and `classes_` containing `1`.
- Major schema version and the exact feature list must match the server.

## Example: train and save

```python
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from skops.io import dump
from phishguard_detection.schema import FEATURE_NAMES

df = pd.read_csv("features.csv")
X, y = df[list(FEATURE_NAMES)].to_numpy(dtype=float), df["label"].to_numpy()
clf = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=-1, random_state=0).fit(X, y)
assert list(clf.classes_) == [0, 1]
dump(clf, "rf-2027-01/model.skops")
```

This is an illustration of the format, not a recommended model or a measured
result.

## How the server uses the model

- Score: `predict_proba(vector)[1] × 100`, reported as `model_probability`.
- Risk: suspicious at ≥ 50, high at ≥ 80 by default (Settings → model thresholds).
  The manifest's `decision_threshold` is recorded but the console thresholds are
  what decide.
- Explanations: SHAP values when `shap` is installed and the model has
  `estimators_` or `tree_` (forests, extra trees, gradient boosting, a single
  tree); coefficient × value for models with `coef_`; otherwise global feature
  importances, labelled as not specific to the URL. Pipelines,
  `HistGradientBoostingClassifier` and calibrated wrappers get no model
  explanations. SHAP is not installed in the
  default image; install `detection[explain]` (which adds `shap`) in the backend image to enable it.
- Policy still applies on top: admin block rules and threat-feed matches win
  over the model.

## Register, activate, roll back

1. Copy the model directory into the server's models directory
   (`/data/models/<model_id>/` in the backend container):

   ```bash
   docker compose cp ./rf-2027-01 backend:/data/models/rf-2027-01
   ```

2. Console → **Models and metrics → Scan for models** (or
   `docker compose exec backend phishguard register-models`). The scan validates
   the manifest, the hash, the schema and loads the model once. Problems are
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
