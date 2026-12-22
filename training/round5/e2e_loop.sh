cd /home/trainer/phishguard/extension
export E2E_ADMIN_PASSWORD='e2e-throwaway-pass-4471'
for r in $(seq 1 ${1:-5}); do
  pkill -f "uvicorn app.main:app --host 127.0.0.1 --port 8099"; sleep 2
  PYTHON=/home/trainer/testenv/bin/python nohup tests/e2e/run-backend.sh > /tmp/e2e-backend.log 2>&1 &
  for i in $(seq 1 30); do curl -sf localhost:8099/api/v1/health >/dev/null && break; sleep 1; done
  docker run --rm --network host --ipc=host -v /home/trainer/phishguard:/repo -w /repo/extension -e E2E_ADMIN_PASSWORD mcr.microsoft.com/playwright:v1.59.0-noble npx playwright test --reporter=line > /tmp/e2e_fix_$r.log 2>&1
  echo "run $r: $(sed 's/\x1b\[[0-9;]*[A-Za-z]//g' /tmp/e2e_fix_$r.log | grep -E 'passed|failed|flaky' | tr '\n' ' ')"
done
