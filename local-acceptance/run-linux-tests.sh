#!/bin/sh
set -eu
python -m pip install --target /tmp/qa-deps pytest pytest-timeout pip-audit ruff >/repo/local-acceptance/test-results/linux-tools-install.log 2>&1
export PYTHONPATH=/tmp/qa-deps:/repo/backend:/repo/detection:/repo/threat_intelligence:/repo/model_pipeline
export PHISHGUARD_TEST_DATABASE_URL=postgresql+psycopg://phishguard:qa-local-disposable-only@phishguard-qa-db/phishguard_linux_qa
export PHISHGUARD_TEST_REDIS_URL=redis://phishguard-qa-redis-alt:6379/13
export OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2
unset PHISHGUARD_BUNDLED_MODELS_DIR
python -m pytest /repo/detection /repo/threat_intelligence /repo/model_pipeline /repo/backend --junitxml=/repo/local-acceptance/test-results/linux-all.xml >/repo/local-acceptance/test-results/linux-all.log 2>&1
python -m pip_audit -r /repo/deploy/backend/constraints.txt --cache-dir /tmp/qa-audit-cache --no-deps --disable-pip --format json -o /repo/local-acceptance/test-results/pip-audit-linux.json >/repo/local-acceptance/test-results/pip-audit-linux.log 2>&1
