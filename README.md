# PhishGuard

Self-hosted phishing link checking for small and medium businesses. A browser
extension checks links before they open, a server decides Allow, Warn or Block,
and an admin console manages policy, devices, reports and false-positive
reviews.

> **Detection status:** no machine-learning model is trained or shipped.
> Verdicts come from explainable heuristic rules on the URL text, and the
> product says so everywhere: **"Not trained — heuristic protection active."**
> A low risk rating is never a guarantee that a link is safe.

## What is in this release

- **Detection engine:** 35 versioned URL features (schema 1.0.0) and weighted
  rules. Each signal reports its feature, value, contribution and a plain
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
- **Model integration, not training:** a replaceable provider interface and a
  model registry that validates, activates and rolls back scikit-learn models
  supplied later. See the [ML training handover](docs/ML_TRAINING_HANDOVER.md).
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
