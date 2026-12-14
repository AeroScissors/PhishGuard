# Reproduction command ledger

Run from `C:\Users\Ignee\Desktop\Projects\PhishGuard` unless stated otherwise.
Date and source: LOCAL_QA_REPORT.md. Passwords/tokens below are placeholders or
explicit throwaway test credentials, never the installed administrator secret.

## Inspection and installation

```powershell
Get-CimInstance Win32_OperatingSystem
Get-PSDrive C
git --version
docker --version
docker compose version
wsl --status
python --version
node --version
npm --version
Get-NetTCPConnection -State Listen
git ls-remote https://github.com/AeroScissors/PhishGuard.git refs/heads/develop
git clone --branch develop --single-branch https://github.com/AeroScissors/PhishGuard.git .
git switch -c qa/windows-local-acceptance
docker desktop start
docker compose up -d --build
docker compose exec backend phishguard setup-token
docker compose cp gateway:/etc/nginx/tls/tls.crt "$env:TEMP\phishguard-local-tls.crt"
Import-Certificate -FilePath "$env:TEMP\phishguard-local-tls.crt" -CertStoreLocation Cert:\CurrentUser\Root
```

Administrator creation, onboarding, rule creation, report review, mode changes,
rollback and settings saves were performed through the actual Chrome console.
No setup token or administrator password is committed. Chrome extension
installation was requested manually after the browser-policy rejection.

## Units, builds and security tools

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e './detection[ml,xgboost]' -e ./threat_intelligence -e './backend[test]' -e ./model_pipeline pip-audit ruff
.\.venv\Scripts\python -m pytest detection threat_intelligence model_pipeline --junitxml=local-acceptance/test-results/python-core.xml
Push-Location extension
npm ci
npm run typecheck
npm test
npm run package
npm audit --json
Pop-Location
Push-Location frontend
npm ci
npm test
npm run build
npm audit --json
Pop-Location
.\.venv\Scripts\python -m ruff check .
.\.venv\Scripts\python -m pip_audit -r deploy/backend/constraints.txt --no-deps --disable-pip --cache-dir "$env:TEMP\phishguard-qa-audit-cache" --format json -o local-acceptance/test-results/pip-audit.json
```

Before-fix focused tests: `pytest threat_intelligence/tests/test_providers.py -k
'validated_numeric or redirect_to_private'`; extension `vitest run
tests/unit/rapid-attempts.test.ts`; frontend `vitest run
tests/shell-status.test.tsx` and `tests/settings-thresholds.test.tsx`; backend
`pytest backend/tests/test_feed_feature_parity.py`; `audit-runtime.py`; and the
mobile geometry assertion in `capture-console.mjs`. Their logs show the failures
before fixes and the later passing runs. See BUG_FIX_REPORT.md.

## Throwaway Python integration infrastructure

```powershell
docker run -d --name phishguard-qa-db -e POSTGRES_USER=phishguard -e POSTGRES_PASSWORD=qa-local-disposable-only -e POSTGRES_DB=phishguard_test -p 127.0.0.1:55432:5432 postgres:16-bookworm
docker run -d --name phishguard-qa-redis-alt -p 127.0.0.1:16379:6379 redis:7-bookworm
docker network create phishguard-qa
docker network connect phishguard-qa phishguard-qa-db
docker network connect phishguard-qa phishguard-qa-redis-alt
docker exec phishguard-qa-db createdb -U phishguard phishguard_linux_qa
$env:PHISHGUARD_TEST_DATABASE_URL='postgresql+psycopg://phishguard:qa-local-disposable-only@localhost:55432/phishguard_test'
$env:PHISHGUARD_TEST_REDIS_URL='redis://localhost:16379/15'
.\.venv\Scripts\python -m pytest backend --junitxml=local-acceptance/test-results/backend.xml
docker run --rm --name phishguard-qa-tests --network phishguard-qa --cpus 2 -v "${PWD}:/repo" -w /repo --entrypoint sh phishguard-backend:local /repo/local-acceptance/run-linux-tests.sh
```

These instances contain only disposable QA data. Never point the test database
variables at the installed application; tests wipe their database. An initial
attempt to bind Redis on 56379 failed due to a Windows reserved port; 16379
worked. The Linux script unsets the image's bundled-model startup setting for
tests that explicitly expect an empty registry.

## Bundled-browser E2E and live screenshots

```powershell
docker exec phishguard-qa-db createdb -U phishguard phishguard_e2e
.\local-acceptance\run-e2e-backend.ps1 # separate terminal; disposable API at 8099
Push-Location extension
npx playwright install chromium
$env:E2E_ADMIN_PASSWORD='synthetic-e2e-password-only-42'
$env:E2E_SITE_PORT='18080'
npx playwright test
Pop-Location
node local-acceptance/capture-console.mjs
```

For a new complete E2E run, stop only that QA API process and recreate only
`phishguard_e2e` (`dropdb --force`, then `createdb` inside phishguard-qa-db),
then restart the script. The suite expects a fresh registry. It maps .test
hosts to the local fixture server and never visits active phishing sites.

## Smoke, persistence, performance and retraining

```powershell
$env:PHISHGUARD_SMOKE_PASSWORD=Get-Content "$env:TEMP\phishguard-qa-admin-password.local" -Raw
.\.venv\Scripts\python scripts/smoke_test.py https://localhost --email local-qa@phishguard.test
docker compose restart db redis backend gateway
.\.venv\Scripts\python local-acceptance/audit-runtime.py
$env:OMP_NUM_THREADS='2'
$env:OPENBLAS_NUM_THREADS='2'
.\.venv\Scripts\python local-acceptance/measure-local.py
Invoke-WebRequest 'https://archive.ics.uci.edu/static/public/967/phiusiil%2Bphishing%2Burl%2Bdataset.zip' -OutFile "$env:TEMP\phishguard-qa-phiusiil.zip"
.\.venv\Scripts\python local-acceptance/prepare-real-data.py
docker compose cp "$env:TEMP\phishguard-qa-real-base.csv" backend:/data/local-qa-real-base.csv
docker compose exec -T -e OMP_NUM_THREADS=2 -e OPENBLAS_NUM_THREADS=2 backend phishguard retrain --algorithm xgboost --base-dataset /data/local-qa-real-base.csv --n-estimators 50 --max-depth 3 --model-id xgb-local-qa-candidate
```

The fresh installation used `PHISHGUARD_HTTP_PORT=18081` and
`PHISHGUARD_HTTPS_PORT=18443`, `docker compose -p phishguard-smoke up -d
--no-build`, its own generated setup token and random password, then
`smoke_test.py https://localhost:18443 --email smoke-admin@phishguard.test
--setup-token <one-time-token> --model-cycle --insecure`. All 29 checks passed.
Only the throwaway `phishguard-smoke` project/volumes were removed afterwards
with `docker compose -p phishguard-smoke down -v`.

UCI provenance, hash, label inversion (UCI 1=legitimate), sample selection and
CC BY 4.0 attribution are retained in retraining-data-provenance.json. Neither
the raw real URLs nor their dataset file are committed. This small run checks
the pipeline; it is not an independent quality evaluation of the shipped model.
