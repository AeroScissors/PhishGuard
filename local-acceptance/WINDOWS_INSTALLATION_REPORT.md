# Windows installation report

Date: 14 December 2026. Source and status vocabulary: LOCAL_QA_REPORT.md.
**Passed for local Windows Docker deployment; actual Chrome extension enrolment
is blocked pending a manual step.**

## Environment

Windows 11 Home Single Language `10.0.26300`; Git 2.55.0; Docker Engine 29.9.3;
Compose v5.7.1; WSL default version 2 (`docker-desktop`); Python 3.12.10;
Node 24.21.0; npm 11.19.0; installed Google Chrome `159.0.8154.58`.
RAM: approximately 15.7 GiB total and 6.0 GiB free at inspection; C: had
33.7 GiB free. Docker exposes 16 logical CPUs and approximately 7.6 GiB RAM.
Ports 80/443 were free before installation. Detailed values: environment.json.
The Codex Chrome integration was available and used; it is distinct from the
PhishGuard extension under test.

Docker was initially stopped: `docker info` failed on the missing Linux engine
pipe. `docker desktop start` resolved this. No repository defect was involved.

## Installation and checks

| Check | Status | Evidence |
|---|---|---|
| Clone latest develop and isolate changes | Passed | Base 9c605c2, dedicated QA branch, previously empty directory |
| Documented Compose build | Passed | Initial command `docker compose up -d --build`; build output retained locally |
| One-shot secrets | Passed | exited 0; existing secrets kept on restart |
| PostgreSQL and Redis | Passed | healthy; pg_isready and authenticated Redis healthcheck succeed |
| Migrations | Passed | 0001–0004 initially, 0005 after feed-parity fix |
| HTTPS/readiness | Passed | https://localhost/api/v1/ready returns 200 with DB and Redis true |
| Initial model registry | Passed | lr-baseline-v1 and xgb-multisource-v1 validated/registered, initially neither active |
| Credentials | Passed | unique generated values, minimum 43 characters; files 0440/0400 and appropriate owners; no values published |
| Published ports | Passed | only gateway 80/443; DB/Redis/backend ports are container-internal; gateway listens on host interfaces for documented office deployment |
| Restart persistence | Passed | before/after: 1 user, 2 devices, 84 verdicts, 2 rules, 3 models; xgb-multisource-v1 active in both snapshots |
| Fresh-volume smoke/model cycle | Passed | separate phishguard-smoke project on 18081/18443; 29/29; QA project/volumes then removed |
| Browser setup | Passed | actual Chrome created first administrator and activated recommended model |
| Extension installation in actual Chrome | Blocked by the environment | chrome://extensions disallowed by browser integration; manual step pending |

Only the generated public localhost certificate was exported to TEMP and added
to `Cert:\CurrentUser\Root` (thumbprint
`CAD90DE62B8531A5C336F9323A366E68899D5EE1`). Chrome then opened the application
without an interstitial. No Chrome certificate-validation flag was disabled.
The separate throwaway smoke runner used its documented `--insecure` option
only for that local API connection; this did not alter Chrome or system TLS.

README now includes current-user Windows certificate trust and the exact
unpacked-folder installation steps. INSTALLATION.md now lists both bundled
models and consistent 4 GB memory guidance. No custom CA was needed on this
network. An attempted QA `docker cp` to container tmpfs `/tmp` was rejected by
Docker's read-only-root handling; the documented `/data` path worked unchanged.

Final application address: https://localhost/. Administrator identifier:
`local-qa@phishguard.test`. The random password is outside the repository at
`%TEMP%\phishguard-qa-admin-password.local`. It is not included in this report.
The recommended model remains in monitoring mode at 88.10/98.41; the small QA
candidate remains registered and inactive. Signed-in sessions survive a normal
restart. Keep the named application volumes for persistence.
