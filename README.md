# PhishGuard

Self-hosted phishing link checking for small and medium businesses. A browser
extension checks links before they open, a server decides Allow, Warn or Block,
and an admin console manages policy, devices, reports and false-positive
reviews.

> **Detection status:** out of the box, verdicts come from explainable
> heuristic rules on the URL text, and the product says so everywhere:
> **"Not trained — heuristic protection active."** Two trained models ship
> with the install and are registered at start-up, but neither is **active**:
> an administrator has to activate one. The better of them, the XGBoost model
> `xgb-multisource-v1`, caught 67% of phishing links on independent data while
> warning on 1.5% of legitimate ones. That misses the project's targets (over
> 90% caught, under 1% legitimate warned), so it is not switched on by default
> (see [Trained models](#trained-models)). A low risk rating is never a
> guarantee that a link is safe.

## What is in this release

- **Detection engine:** 63 versioned URL features (schema 1.1.0; models built
  on the 35 features of schema 1.0.0 still load) and weighted rules. Each signal reports its feature, value, contribution and a plain
  explanation. The URL is never visited.
- **Policy:** admin block and allow lists (block always wins, conflicts are
  shown), optional threat feeds, configurable thresholds and actions, and risk
  levels (Low, Suspicious, High, Unknown) kept separate from actions (Allow,
  Warn, Block).
- **Browser extension (Manifest V3, Chromium 116+):** checks clicked, opened,
  typed and redirected links, shows a warning page, never treats a server
  failure as a passed check, takes false-positive reports, and enforces admin
  block rules in the browser itself.
- **Admin console:** dashboard, verdict history, lists, devices and enrolment,
  false-positive review and export, models, retraining datasets, reports (CSV
  and print) and settings. Roles: viewer, analyst, admin.
- **Models:** a replaceable provider interface and a model registry that
  validates, activates and rolls back trained models in three safe formats
  (scikit-learn linear models in skops, scikit-learn tree models in PhishGuard's
  data-only tree JSON, XGBoost JSON), each with per-link explanations in plain
  words. The `lr-baseline-v1` and `xgb-multisource-v1` models in `models/` are
  installed and registered at start-up, never activated automatically. See [Model integration](docs/MODEL_INTEGRATION.md).
- **Retraining:** `phishguard retrain` trains a new model (logistic regression,
  random forest, extra trees, gradient boosting or XGBoost) from
  administrator-approved console feedback, enabled public threat feeds and an
  optional labelled base dataset, picks thresholds on a validation split,
  evaluates it once on held-out sites, compares it with the active model on
  the same sites, and registers it without activating it.
- **ML training kit:** `python scripts/build_ml_training_kit.py` builds
  `ML_TRAINING_KIT.zip`, which lets a developer train a compatible model (for
  example in a Kaggle CPU notebook) without the rest of PhishGuard. Its sources
  are in `ml_training_kit/`.
- **Deployment:** Docker Compose with PostgreSQL, Redis, the API and an HTTPS
  gateway. Secrets and a self-signed certificate are generated on first start.
  Nothing is hard-coded, and the database and Redis are not exposed.

## Install

Requirements: Docker Engine with Compose v2 (or Docker Desktop on Windows), 2
CPU cores, 4 GB RAM.

```bash
git clone https://github.com/AeroScissors/PhishGuard.git
cd PhishGuard
git checkout develop
docker compose up -d --build
docker compose exec backend phishguard setup-token
```

Open `https://<your-server>/`, accept or replace the self-signed certificate,
and create the first administrator with the setup token. Then create an
enrolment code under **Devices** and install the extension.

If the build stops with a certificate error on a company network, put the
network's CA certificate in `deploy/certs/` and build again (see
`deploy/certs/README.md`).

Full steps for Linux and Windows, custom ports, your own certificate, backups and
upgrades are in [Installation](docs/INSTALLATION.md). To check an install:

```bash
PHISHGUARD_SMOKE_PASSWORD='<a new strong password>' \
  python3 scripts/smoke_test.py https://<your-server> --email admin@<your-domain> \
  --setup-token <token> --insecure
```

Add `--model-cycle` to also activate the shipped model, check a link with it
and roll back to rules.

## Trained models

`models/xgb-multisource-v1/` holds an XGBoost model (623 trees, native XGBoost
JSON, 21.9 MB) trained on 438,546 of a pool of 730,827 URLs, with the 63 features of schema
1.1.0. Its data came from PhiUSIIL, Phishing.Database, a Hugging Face phishing
dataset and the Common Crawl URL index, split by site so no site is in both
training and test. It was chosen over random forest, extra trees, gradient
boosting, histogram gradient boosting, LightGBM and logistic regression because
it caught the most phishing on validation sites at a 1% legitimate warning rate.

| Data | Phishing caught | Legitimate links warned |
|---|---|---|
| Held-out test sites from the training sources (suspicious threshold 0.881) | 75.9% | 0.93% |
| Independent sets never used for training or thresholds (0.881) | 67.1% | 1.50% (deep links 1.37%) |
| Independent sets, high threshold 0.984 | 50.0% | 0.19% |
| `lr-baseline-v1` on the same independent sets (0.5) | 95.8% | 85.5% |
| Heuristic rules on the same independent sets | 11.4% | 0.55% |

It misses more phishing home pages (45.7% caught) than phishing links with a
path (79.6%), and it warns more often on small sites' documentation pages on
new top-level domains and on some popular sign-in and file-sharing links (for
example Google Docs, Zoom and link shorteners). Explanations name the facts of
the address that moved the score, such as "The web address uses HTTPS, which
lowered the risk estimate." Full numbers, sources and licences are in the
round-5 evaluation reports kept with the release notes.

`models/lr-baseline-v1/` holds the earlier logistic regression model trained on
PhiUSIIL alone. It warns on almost every legitimate link with a path or query
and is kept only for comparison.

Both are installed after checking their SHA-256 hash, feature schema and
format. To try one on a test install:

1. In the console, open **Models**, review the metrics and evaluation notes,
   and choose **Activate**. For `xgb-multisource-v1`, leave **Also use its
   suggested thresholds** ticked: its scores are meant to be read at 0.881
   (suspicious) and 0.984 (high), not the default 0.5 and 0.8. Confirm the
   warning.
2. Checks now report the trained model, its version and the facts that pushed
   the score up or down. Cached verdicts are cleared when you activate. Allow
   and block lists and threat feeds still take precedence.
3. To go back, choose **Roll back** on the active model, or **Return to
   heuristics** at the top of the page. Rolling back does not change the
   thresholds; reset them in **Settings** if you applied suggested ones.

To retrain with your own data (for example legitimate deep links your staff
use), on the server:

```bash
docker compose cp my-dataset.csv backend:/data/base.csv
docker compose exec backend phishguard retrain --algorithm xgboost --base-dataset /data/base.csv --include-feeds
```

The base CSV has a `label` column (1 phishing, 0 legitimate), optional
`registrable_domain` and `source` columns and the 63 features, as written by the
ML training kit's `featurize.py`. Approved false-positive and false-negative
reports are always added; `--include-feeds` adds enabled threat feeds.
`--algorithm` is `logistic_regression` (default), `random_forest`,
`extra_trees`, `gradient_boosting` or `xgboost`. The command prints the test
results by source and by URL shape, the suggested thresholds and, when a model
is active, both models' results on the same held-out sites. The new model is
registered with a new id and has to be activated in the console; its suggested
thresholds are applied only if you choose them when activating.

To evaluate a model on your own URL lists without visiting any of them:

```bash
pip install -c deploy/backend/constraints.txt "./detection[ml,xgboost]"
python scripts/evaluate_model.py --model-dir models/lr-baseline-v1 \
  --phishing feed=phishing.txt --legitimate intranet=legit-a.txt --legitimate bookmarks=legit-b.txt \
  --per-domain-cap 3 --out result.json
```

Each `--phishing` or `--legitimate` list is plain text, one URL per line, and
can be given as `NAME=PATH`. The result has recall and false-positive rate at
the console thresholds, the model's own thresholds and any `--thresholds`, per
list, per URL shape (home page or deep link), and the heuristic rules for
comparison.

## Browser extension

```bash
cd extension && npm ci && npm run package    # writes phishguard-extension-<version>.zip
```

Load `extension/dist` unpacked, or deploy the package through device
management. See [Extension](docs/EXTENSION.md) and
[Browser limitations](docs/BROWSER_LIMITATIONS.md) for exactly what is and is not
covered.

## Repository layout

| Folder | Contents |
|---|---|
| `detection/` | URL parsing, feature schema and extraction, heuristic rules, detection providers, model artifact checks |
| `threat_intelligence/` | Feed providers (PhishTank, OpenPhish, offline fixture) |
| `backend/` | FastAPI service, database models, Alembic migrations, `phishguard` CLI |
| `model_pipeline/` | Offline helpers for model builders: schema, featurising, manifests |
| `extension/` | Manifest V3 extension with unit and end-to-end tests |
| `frontend/` | React admin console |
| `deploy/` | Dockerfiles, gateway and Redis configuration |
| `ml_training_kit/` | Sources of the ML training kit (docs, scripts, Kaggle notebook, examples) |
| `scripts/` | Install smoke test, ML training kit builder |
| `sandbox/` | Design note for the optional URL sandbox (not shipped) |
| `docs/` | Documentation |

## Development and tests

```bash
# Python packages; the backend tests need PostgreSQL and Redis (see backend/tests/conftest.py)
pip install -e "./detection[ml]" -e ./threat_intelligence -e "./backend[test]" -e ./model_pipeline
pytest detection threat_intelligence model_pipeline backend

# Extension and console
(cd extension && npm ci && npm run typecheck && npm test)
(cd frontend && npm ci && npx tsc --noEmit && npx vitest run)
```

The extension's real-Chromium tests need a running backend; see
[extension/tests/e2e/README.md](extension/tests/e2e/README.md). Latest results are
in the [Test report](docs/TEST_REPORT.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation](docs/INSTALLATION.md)
- [API](docs/API.md)
- [Security](docs/SECURITY.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Extension](docs/EXTENSION.md)
- [Browser limitations](docs/BROWSER_LIMITATIONS.md)
- [Test report](docs/TEST_REPORT.md)
- [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Model integration](docs/MODEL_INTEGRATION.md)
- [ML training handover](docs/ML_TRAINING_HANDOVER.md)
- [Final report](docs/FINAL_REPORT.md)

## Status

Pre-release, under review on the `develop` branch. The
[Final report](docs/FINAL_REPORT.md) lists what is complete, partial, unverified
and deferred.
