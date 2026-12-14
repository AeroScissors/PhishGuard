$ErrorActionPreference = 'Stop'
$env:PHISHGUARD_ENV = 'development'
$env:PHISHGUARD_DATABASE_URL = 'postgresql+psycopg://phishguard:qa-local-disposable-only@localhost:55432/phishguard_e2e'
$env:PHISHGUARD_REDIS_URL = 'redis://localhost:16379/14'
$env:PHISHGUARD_DATA_DIR = Join-Path $env:TEMP ('phishguard-e2e-' + [guid]::NewGuid().ToString('N'))
$env:PHISHGUARD_COOKIE_SECURE = 'false'
$env:PHISHGUARD_FEED_SCHEDULER_ENABLED = 'false'
$env:PHISHGUARD_BUNDLED_MODELS_DIR = Join-Path $PSScriptRoot '../models'
$env:PHISHGUARD_ACTIVATE_BUNDLED_MODEL = 'false'
$env:OMP_NUM_THREADS = '2'
$env:OPENBLAS_NUM_THREADS = '2'
$qaPython = Join-Path $PSScriptRoot '../.venv/Scripts/python.exe'
Push-Location (Join-Path $PSScriptRoot '../backend')
& $qaPython -m alembic upgrade head
# Windows PowerShell 5.1 puts a UTF-8 byte-order mark in front of text piped to a
# program; utf-8-sig drops it so the stored password is exactly the one given.
$env:PYTHONIOENCODING = 'utf-8-sig'
'synthetic-e2e-password-only-42' | & $qaPython -m app.cli create-admin --email e2e-admin@phishguard.test --name 'E2E admin'
Remove-Item Env:PYTHONIOENCODING
& $qaPython -m uvicorn app.main:app --host 127.0.0.1 --port 8099 --log-level warning
