# Day 1 URL classifier baseline

The December 16, 2026 UTC run uses PhishTank for phishing URLs and Majestic
Million for likely legitimate domains. OpenPhish requires prior written
consent for product development. No consent was available for this run, so the
three-source milestone remains open. The loader accepts a local OpenPhish
snapshot when authorized. [OpenPhish terms](https://www.openphish.com/terms.html)

## Snapshots

| Source | Downloaded (UTC) | Snapshot | Bytes | SHA-256 |
| --- | --- | --- | ---: | --- |
| PhishTank verified online database | 2026-12-16 18:25 | `phishtank.csv.gz` | 1,492,271 | `87de11bc923ef1439d3514e3c59963295a402b7aaf60842d4a04fc4a726fdbaa` |
| Majestic Million | 2026-12-16 18:26 | `majestic_million.csv` | 80,250,262 | `9dd7c0e622304f1f1d68bc543f79bcb81ef669e0a4c1e524c22895b5674bd87d` |

PhishTank supplied 41,808 entries. The feed parser skipped four and
normalization removed 170 duplicate URLs, leaving 41,634 phishing rows.
[PhishTank database documentation](https://phishtank.org/developer_info.php) ·
[PhishTank terms](https://phishtank.org/terms.php)

The negative class uses ranks 1–30,000 from the **Majestic Million by Majestic**
under CC BY 3.0. Each domain became an HTTPS home-page URL. Excluding 398
entries on registrable domains present in the phishing snapshot left 29,602
likely legitimate rows. Popularity is a weak label, and this transformation
provides no legitimate deep links. [Majestic Million and attribution](https://majestic.com/reports/majestic-million/) ·
[CC BY 3.0](https://creativecommons.org/licenses/by/3.0/)

The snapshot files, feature CSV, and experimental model are kept under the
git-ignored `data/day1/` directory. Training treated all entries as URL text.
The two download endpoints update over time, so use the original files and
compare the SHA-256 values to repeat this exact data selection.

## Collect and train

From the repository root, with Python 3.12 and Docker Desktop installed, run
these commands in PowerShell. Reuse archived files with the hashes above if
you have them. For fresh snapshots, download to a new directory so you can
keep the previous run. Follow PhishTank's application-key guidance for
scheduled collection.

```powershell
New-Item -ItemType Directory -Force data/day1
curl.exe --fail --location --proto '=https' --max-time 120 --user-agent 'phishtank/PhishGuard' --output data/day1/phishtank.csv.gz https://data.phishtank.com/data/online-valid.csv.gz
curl.exe --fail --location --proto '=https' --max-time 120 --output data/day1/majestic_million.csv https://downloads.majestic.com/majestic_million.csv
Get-FileHash data/day1/phishtank.csv.gz,data/day1/majestic_million.csv

py -3.12 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -c deploy/backend/constraints.txt './detection[ml]' ./threat_intelligence 'pandas==3.1.2'
& $py -m training.day1.prepare --phishtank data/day1/phishtank.csv.gz --majestic data/day1/majestic_million.csv --output data/day1/features.csv |
    Tee-Object -FilePath data/day1/snapshot-audit.json

$model = 'lr-phishtank-majestic-20261216'
$artifact = "data/day1/$model"
& $py ml_training_kit/scripts/train_example.py data/day1/features.csv $artifact --algorithm logistic_regression --seed 42 --test-size 0.2 --val-size 0.2 --per-domain-cap 5 --disable-features tld_risk_score --suspicious-fpr 0.01 --high-fpr 0.001
& $py ml_training_kit/scripts/make_manifest.py $artifact --model-version 1.0.0 --training-date 2026-12-16 `
    --provenance 'PhishTank verified online CSV and Majestic Million top 30,000 domains, downloaded 2026-12-16 UTC. Majestic data by Majestic, CC BY 3.0, converted to HTTPS home-page URLs. See training/day1/README.md for snapshot hashes. OpenPhish excluded.' `
    --methodology 'Balanced logistic regression. Seed 42, group split by registrable domain, approximately 60/20/20. Cap of 5 URLs per class and domain, normalized duplicates and conflicting top-sites domains removed, historical TLD risk score disabled. Thresholds selected on validation. Test benign samples are inferred HTTPS home pages only.' `
    --metrics "$artifact/metrics.json"
```

For an authorized three-source run, include `--openphish data/day1/openphish.txt`
in the preparation command. Record that snapshot's download time, SHA-256 and
authorization separately. Use new output filenames, a new model ID, and the
actual snapshot and training dates in the manifest. The audit JSON records
row counts, duplicates, exclusions, and hashes for every input.

## Baseline results

`lr-phishtank-majestic-20261216@1.0.0` used 36,755 rows after sampling at most
five examples per class and registrable domain. Training, validation, and test
sets contained 22,074, 7,330, and 7,351 rows respectively, with zero registrable
domains shared between any sets. The manifest check reproduced 25 stored
predictions. The verifier from the packaged training kit also scored eight
reserved sample URLs successfully.

| Threshold | Phishing recall | Legitimate false-positive rate |
| --- | ---: | ---: |
| Validation-selected decision point (0.761620) | 91.44% (1,314 / 1,437) | 0.51% (30 / 5,914) |
| Suggested warning point (0.587857) | 92.28% (1,326 / 1,437) | 1.07% (63 / 5,914) |

All likely legitimate test URLs were home pages. The experiment cannot
estimate the false-warning rate on legitimate links with paths or query
strings. Keep this baseline for comparison and measure it on independent
legitimate deep links before considering staff-facing use.

## Verify the Docker API

This starts a separate Compose project with its own database and volumes.
Only the HTTPS gateway is exposed, on loopback port 18443. Use the model and
artifact variables from the training step.

```powershell
$compose = @('-p', 'phishguard-day1-verify', '-f', 'docker-compose.yml', '-f', 'training/day1/compose.verify.yml')
docker compose @compose up -d --build --wait
docker compose @compose cp $artifact 'backend:/data/models/'

$env:PHISHGUARD_SMOKE_PASSWORD = [guid]::NewGuid().ToString('N')
$setup = (docker compose @compose exec -T backend cat /data/setup_token).Trim()
& $py scripts/smoke_test.py https://localhost:18443 --insecure --email day1-smoke --setup-token $setup --baseline-model $model
Remove-Item Env:PHISHGUARD_SMOKE_PASSWORD
Remove-Variable setup
docker compose @compose stop
```

The smoke test uses the Compose stack's self-signed certificate, registers the
artifact through the admin API, and enrolls a test device. It activates the
baseline in the isolated stack, sends a reserved `.test` URL to
`POST /api/v1/check`, verifies the explanation and saved verdict, and rolls
back. Initial setup is needed once per test database. To repeat against the
same stack, use the existing test administrator password and omit
`--setup-token`, or use a new Compose project name for a fresh database.

The verification run passed on Windows with Docker Desktop, PostgreSQL 16,
and Redis 7. The authenticated check of
`http://smoke-model-check.example.test/account/verify` returned HTTP 200
with action `allow`, provider `lr-phishtank-majestic-20261216@1.0.0`,
and this explanation:

> The website name is 30 characters long, which raised the risk estimate.

The API rejected an invalid device key with HTTP 401. The verdict was read
back from history with the same model version. The smoke test confirmed
rollback and restored the test stack's previous model and settings.
