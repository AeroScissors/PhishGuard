# Local acceptance report — 14 December 2026

**Overall: partially supported; final acceptance remains open.** The Windows
Docker installation and controlled functional checks work. Actual Chrome admin
testing was completed, but installation of PhishGuard into the dedicated actual
Chrome profile is awaiting the user's manual action. Real-site extension
compatibility therefore cannot be signed off.

Base: `develop`, `9c605c2615fda7295db3a7554736ba5e6878f599`.
Tested application source: `fcd589c2e27ef89e00baad463f2e2c67e20ed46b`.
Branch: `qa/windows-local-acceptance`. No push, merge or release was performed.
The folder was empty before cloning. All dates below use Asia/Calcutta.

Status vocabulary throughout this directory: **Passed** means observed locally;
**Failed** means an observed unsuccessful check; **Partially supported** means
limited coverage; **Not tested** means no local evidence; **Blocked by the
environment** means a specific capability or access restriction prevented it.
Historical reports were read as context, never counted as local results.

## Results

| Area | Local status and evidence |
|---|---|
| Clean Windows Docker installation | Passed; fresh clone, build, generated secrets, TLS, migrations, readiness, both models registered; see WINDOWS_INSTALLATION_REPORT.md |
| Initial administrator | Passed through actual installed Google Chrome 159, using one-time setup token |
| Trained model | Passed; actual Chrome onboarding, monitoring, 88.10/98.41, live 63-feature verdicts and TreeSHAP, warnings-only and monitoring restoration |
| Policies, feedback and retraining | Passed controlled workflows; approval clicked in actual Chrome; CLI trained and registered an inactive candidate from 1,000 real labelled URL records plus one approved QA report |
| Regression | Passed Linux Python suites, extension/frontend units, types/builds and fresh-backend bundled-Chromium E2E; exact results in test-results and FINAL_ACCEPTANCE_CHECKLIST.md |
| Fresh installation smoke | Passed 29/29 checks, including setup and both model cycles, on a separate fresh-volume Compose project; the previous 30 count was not reproduced |
| Browser extension in actual Chrome | Blocked by the environment; browser policy rejected chrome://extensions and prohibited alternate automation for that action; manual installation requested |
| Real websites with installed extension | Not tested pending actual Chrome extension installation; no signed-in mailboxes or private documents accessed |
| Admin console | Partially supported: all pages visited in actual Chrome, key workflows exercised, 18 responsive screenshots in bundled Chromium; not every destructive/account control, error state, or keyboard path was exercised |
| Security | Passed scoped controls, audits and regressions; not a comprehensive penetration-test or production-security guarantee |
| Performance | Passed modest local measurement, not a capacity guarantee; actual Chrome extension latency remains unmeasured |
| Independent model quality | Not tested; previous recall/FPR figures remain historical training-run reports |

## Test execution qualifications

Native Windows initially produced 136 passed/1 failed for detection, feeds and
pipeline, and 118 passed/1 failed for backend. The failures were a symlink test
requiring an unavailable Windows privilege and a POSIX `0600` assertion that is
not meaningful on Windows. They are retained in the native logs. Those checks
passed inside Linux on this Windows Docker host; Windows permissions were not
weakened to make them pass.

The first Linux runner inherited the production image's bundled-model setting,
causing one test that expects an empty registry to fail (258 passed). The runner
now unsets that setting; it does not change the production application. The
clean rerun passed 259 tests; the final expanded run passed 261 tests in
146.13 seconds (`linux-all.log`).

The initial E2E run passed 26/27. A typed-navigation test read history before its
asynchronous check completed. It now polls for the actual record. A repeat on
the same database also failed the fresh-registry expectation; the documented
fresh database was restored, then all 27 passed in 27.6 seconds. No timeout was
increased, no retry added, and the old 5.5-second repeated-click sleeps were
removed.

## Remaining acceptance gates

1. Manually load `extension/dist` in a dedicated actual Chrome profile and
   confirm enrolment. The extension ZIP is built locally in `extension/`.
2. Verify its real Chrome worker, popup, errors, requests and policy sync, then
   complete public-site compatibility and controlled navigation testing there.
3. Use dedicated Gmail/Outlook test accounts and controlled messages with the
   user's permission. No email was sent.
4. Complete untested UI/accessibility cases and review the documented model
   false positives before a pilot. Monitoring mode remains the final state.

Reproduction commands are in COMMANDS.md; defects and before/after evidence are
in BUG_FIX_REPORT.md. Screenshots are live browser captures, never generated
from source images. Credentials, private keys and raw real-URL datasets remain
outside Git.
