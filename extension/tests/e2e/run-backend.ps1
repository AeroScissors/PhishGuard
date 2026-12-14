# Windows version of run-backend.sh: starts a throwaway PhishGuard API on port
# 8099 for the extension end-to-end tests. It uses the throwaway test containers
# described in README.md and wipes its own database (phishguard_e2e) and Redis
# db 14 first. Never point this at real data.
$ErrorActionPreference = 'Stop'
if (-not $env:E2E_ADMIN_PASSWORD) { throw 'Set E2E_ADMIN_PASSWORD to a throwaway password of 12+ characters.' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$python = Join-Path $repo '.venv/Scripts/python.exe'

docker exec phishguard-test-db dropdb --if-exists --force -U phishguard phishguard_e2e
docker exec phishguard-test-db createdb -U phishguard phishguard_e2e
docker exec phishguard-test-redis redis-cli -n 14 flushdb | Out-Null

$env:PHISHGUARD_ENV = 'development'
$env:PHISHGUARD_DATABASE_URL = 'postgresql+psycopg://phishguard:test-only-password@localhost:55432/phishguard_e2e'
$env:PHISHGUARD_REDIS_URL = 'redis://localhost:16379/14'
$env:PHISHGUARD_DATA_DIR = Join-Path $env:TEMP ('phishguard-e2e-' + [guid]::NewGuid().ToString('N'))
$env:PHISHGUARD_COOKIE_SECURE = 'false'
$env:PHISHGUARD_FEED_SCHEDULER_ENABLED = 'false'
# The shipped models are registered but not turned on, so every test starts from the heuristic rules.
$env:PHISHGUARD_BUNDLED_MODELS_DIR = Join-Path $repo 'models'
$env:PHISHGUARD_ACTIVATE_BUNDLED_MODEL = 'false'
Push-Location (Join-Path $repo 'backend')
try {
    & $python -m alembic upgrade head
    # Windows PowerShell 5.1 puts a byte-order mark in front of text piped to a
    # program; utf-8-sig drops it so the stored password is exactly the one given.
    $env:PYTHONIOENCODING = 'utf-8-sig'
    $env:E2E_ADMIN_PASSWORD | & $python -m app.cli create-admin --username e2e-admin@phishguard.test --name 'E2E admin'
    Remove-Item Env:PYTHONIOENCODING
    & $python -m uvicorn app.main:app --host 127.0.0.1 --port 8099 --log-level warning
} finally { Pop-Location }
