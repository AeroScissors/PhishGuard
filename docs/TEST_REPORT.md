# Test report

> Independent local Windows/Docker results:
> [local QA report](../local-acceptance/LOCAL_QA_REPORT.md) and
> [local acceptance checklist](../local-acceptance/FINAL_ACCEPTANCE_CHECKLIST.md).
> Earlier results below are historical and are not counted as local evidence.

Results of the runs made on 13 and 14 December 2026 on the `develop` branch, on Linux
(x86-64, CPU only). Each number below comes from a run whose machine-readable
output is kept with the release notes (JUnit XML for pytest, JSON for Vitest and
Playwright). Nothing here was estimated.

All test data uses reserved or synthetic names (`.test`, `.example`,
`192.0.2.0/24`). No test contacts a real phishing site or a real threat feed.

## Sixth round: final QA and acceptance (14 December 2026)

Runs on the final `develop` code (head after commit `96c50f0` plus the
documentation commit). These numbers replace earlier ones where they differ.
Raw outputs are in `final/test-results/` with the release deliverables.

### Test suites

| Suite | Result |
|---|---|
| Detection engine | **127 passed** |
| Backend API (real PostgreSQL 16 and Redis), including new tests for the three enforcement modes, onboarding, monitoring and rollback of thresholds | **119 passed**, 0 failed |
| Threat intelligence | **8 passed** |
| Model pipeline | **2 passed** |
| Admin console unit (Vitest), TypeScript check and production build | **19 passed**; typecheck clean; build OK |
| Extension unit (Vitest) and TypeScript check | **26 passed**; typecheck clean |
| Extension end-to-end, real Chromium, fresh backend per run | **10 repeated runs of the 26-test suite: all passed (260 of 260)**; after the redirect change, **3 runs of 27 tests: all passed** |
| Ruff with security rules (`E4,E7,E9,F,B,S`), repository `ruff.toml` | clean (2 small findings fixed) |
| `pip-audit` on `deploy/backend/constraints.txt` | no known vulnerabilities |
| `npm audit` (console and extension, production and all) | 0 vulnerabilities |
| Docker Compose from a fresh clone of `develop`, `--no-cache` build, fresh volumes, README steps only | all services healthy; migrations 0001 to 0004; both shipped models installed, neither active; **smoke test with `--model-cycle`: 30 of 30 checks passed**; onboarding clicked through in the built console in real Chromium |

The only addition to the README steps was the HTTPS-inspection CA of this test
network in `deploy/certs/`, as `deploy/certs/README.md` describes. It is ignored
by git and was not committed.

### Live verification of the model workflow

`live_verify.py` drove a real server (PostgreSQL, Redis, the final code) over
HTTP with an enrolled device key. Before retraining, **37 of 37** checks passed:

- the onboarding endpoint offers `xgb-multisource-v1` with thresholds 88.10 and
  98.41 and the independent results 67.1% / 1.50% exactly as its `metrics.json`
  reports them;
- activation cannot jump to `enforce` (422), needs `confirm` and starts in
  `monitor`; heuristic thresholds are not changed;
- in `monitor` the rules decide, the browser response carries no model result,
  and the verdict stores the model's result with TreeSHAP explanations and all
  63 features;
- in `warn_only` a High-risk model verdict is a warning, never a block;
  `enforce` needs a confirmation; each change is audited;
- in all three modes a block-list rule wins over an allow-list rule, an
  allow-list rule overrides the model, and an exact threat-feed match decides;
- a false-positive report sent with the extension's key is pending, is left out
  of exports until approved, is exported with label 0 and the 63 features after
  approval, and the extension sees the outcome.

Then `phishguard retrain --algorithm xgboost` ran on 50,000 real labelled URLs
(25,000 from the Phishing.Database active list, 25,000 from a Common Crawl
shard) plus the approved report: 13 seconds, split by site (0 sites shared),
test precision 0.967, recall 0.978, false positive rate 3.66%, registered and
not activated, compared with the active model on the same 10,555 rows. **These
numbers check the pipeline only**: each class came from one source, so the
model can learn the source, and they are not comparable with the independent
evaluation of `xgb-multisource-v1`. After retraining, **9 of 9** checks passed:
the new model was registered and inactive, activated in `warn_only`, explained
its verdicts, and rollback returned to `xgb-multisource-v1` in `monitor` with
its thresholds 88.10 and 98.41 restored, then to heuristics.

**Defect found and fixed:** rolling back a model that had been activated with
its suggested thresholds left those thresholds in place, so the previous model
ran at the wrong thresholds (31.22 and 74.03 instead of 88.10 and 98.41).
Activation now records the thresholds in effect and rollback restores them
(migration 0004, regression test).

### Feature parity with real Chromium

6,000 real URLs (from the phishing and Common Crawl samples) were parsed by
real Chromium's URL parser and normalised by the extension's code, then
featurised and scored, and compared with the server's own normalisation:
5,996 gave identical URL text and identical 63 features; 5,999 of 6,000 gave the
same decision at 88.10. The differences came from Chromium percent-encoding
apostrophes and `<`, and dropping an empty `?`, which change `url_length`,
`query_length`, `digit_count`, `url_entropy` and `percent_encoded_count`.
The largest probability difference was 0.114.

### Browser coverage change

A new end-to-end test follows a link to a safe page that redirects (HTTP 302)
to a phishing-looking page that takes 6 seconds to answer. With the old code
the warning appeared after 6.1 seconds, when the page answered (test failed).
The extension now starts the check at `webRequest.onBeforeRedirect`, and the
warning appears before the page answers (test passed in 3 of 3 full runs).

### Console review

Every page was captured on desktop (1366 px) and phone (390 px) width in two
states (heuristics with the setup panel; model in monitoring mode), with a check
for horizontal page overflow (none) and console errors (none apart from the
expected 401 before sign-in). Defects found and fixed: registered models were
all labelled "1.0.0"; retraining label counts showed "[object Object]"; the
verdict history pushed the date column off screen; the evaluation table was
clipped on phones; the "Why" table on the verdict page was clipped beside the
verdict panel; the dashboard's recent list did not say what action was taken.

### Not tested this round

- Real Gmail, Outlook on the web and Google Search with the extension: no
  account was signed in, and this network refuses direct requests to Google.
- Microsoft Edge, managed installation by policy, Docker on Windows or macOS.
- Real company traffic; any detection measurement beyond the round-5
  evaluation and the pipeline check above.

## Fifth round: trained XGBoost model (13-14 December 2026)

Runs made after adding feature schema 1.1.0, the shipped `xgb-multisource-v1`
model, plain-English explanations, the suggested-threshold option and the
comparison in retraining, on the final `develop` code. These numbers replace
earlier ones where they differ. The full round-5 reports (dataset audit, model
comparison, independent evaluation, explainability checks) are kept with the
release notes.

### Test suites

| Suite | Result |
|---|---|
| Detection engine, including 3 new explanation tests | **127 passed** |
| Backend API (real PostgreSQL 16 and Redis), including 7 new tests for the shipped XGBoost model | **105 passed**, 0 failed |
| Threat intelligence | **8 passed** |
| Model pipeline | **2 passed** |
| Admin console unit (Vitest) and production build | **15 passed**; build OK |
| Extension unit (Vitest) and TypeScript check | **26 passed**; typecheck clean |
| Extension end-to-end, real Chromium against a fresh backend per run, including a new XGBoost activation test | final two runs **25 passed**; all 9 full runs after the flaky-test fix passed |
| Ruff (`F`, `E9`, `B`; `B008` ignored for FastAPI `Depends`) on product code | clean |
| `pip-audit` on `constraints.txt` | no known vulnerabilities |
| `npm audit` (console and extension) | 0 vulnerabilities |
| Docker Compose clean install, fresh volumes | all services healthy; both shipped models registered, neither active; **smoke test with `--model-cycle`: 23 of 23 checks passed** |
| `phishguard retrain --algorithm xgboost` in the container on 60,000 real labelled URLs, with `xgb-multisource-v1` active | exit 0 in 28 s; registered, not activated; compared with the active model on the same 12,053 held-out rows |

**Flaky end-to-end test fixed.** "each blocked attempt is recorded, not only
the first" failed because the previous test had checked the same URL about a
second earlier, and the extension keeps a block verdict for 5 seconds, so the
first click never reached the server. The test now waits 5.5 seconds before
each attempt. A backend rate-limit test that could fail at a minute boundary
was also fixed.

### Model results

| Data | Phishing caught | Legitimate warned |
|---|---|---|
| Test sites from the training sources, threshold 0.881 | 75.9% | 0.93% |
| Independent sets, threshold 0.881 | 67.1% | 1.50% (deep links 1.37%, home pages 1.72%) |
| Independent sets, threshold 0.984 | 50.0% | 0.19% |
| Independent sets, heuristic rules | 11.4% | 0.55% |
| Independent sets, `lr-baseline-v1` at 0.5 | 95.8% | 85.5% |

The targets (over 90% caught, under 1% warned) were not met. Feature
computation plus scoring took 1.9 ms (median) and explanations 13 ms.

## Fourth round: tree models and lr-multisource-v2 review (13 December 2026)

Runs made after adding the `phishguard_tree_json` and `xgboost_json` model
formats, the version 2.0.0 training kit and the new retraining options, on the
final `develop` code. These numbers replace earlier ones where they differ.

### Test suites

| Suite | Result |
|---|---|
| Detection engine, including 20 new tree-model tests (export, loading, tampering, size limits, explanations, verification samples) | **124 passed** |
| Backend API (real PostgreSQL 16 and Redis), including 11 new model-format tests | **98 passed**, 0 failed |
| Threat intelligence | **8 passed** |
| Model pipeline | **2 passed** |
| Admin console unit (Vitest), TypeScript check and production build | **15 passed**; typecheck clean; build OK |
| Extension unit (Vitest) and TypeScript check | **26 passed**; typecheck clean |
| Extension end-to-end, real Chromium against a fresh backend per run | last two full runs **24 passed**, 22.4 s and 22.5 s; see the flaky test below |
| Ruff (`F`, `E9`, `B`) on all Python | clean |
| `pip-audit` on `constraints.txt` and on the installed training kit packages | no known vulnerabilities |
| `npm audit` (console and extension) | 0 vulnerabilities |
| Database migration `0002` on a scratch database | upgrade and downgrade worked; `alembic check` clean |
| Docker Compose clean install from a `git archive` of the code, built with `--no-cache` | all services healthy; migrations 0001 and 0002 ran; backend log `bundled model lr-baseline-v1: installed`; xgboost 3.4.1 and scikit-learn 1.10.0 import and fit in the image; **smoke test with `--model-cycle`: all 17 checks passed** |
| `phishguard retrain --algorithm xgboost` inside the running container on a 3,000-row synthetic base dataset | exit 0; registered as `xgboost_json` with `tree_shap` explanations; not activated; detection stayed on the heuristic rules |

**Flaky end-to-end test.** "each blocked attempt is recorded, not only the
first" failed in three full runs and passed when run alone. The round-3 code
passed all 24 in the same environment, and the round-4 code then passed all 24
twice in a row on fresh backends. The failing runs were slower (35 to 54 s
against 22 s), so the test looks timing-sensitive, but this is not proven to be
unrelated to the change.

### Training kit 2.0.0

On synthetic data with reserved domains: the parity check passed (41 URLs);
`featurize.py` and `audit_dataset.py` ran; for each of the five algorithms
(logistic regression, random forest, extra trees, gradient boosting, XGBoost)
`train_example.py`, `make_manifest.py` and `verify_artifact.py` ran and the
artifact passed. The Kaggle notebook's code cells, run as a script with Kaggle
paths replaced and package installation skipped, exited 0 and produced the
ZIP. The notebook was not run on Kaggle.

### lr-multisource-v2

The artifact matches its manifest hash, loads with the unchanged trusted-type
list and passes validation. It was not added to the repository or activated.
The independent evaluation (URL text only) and the dataset-bias notes are kept
with the release notes as `EVALUATION_AND_BIAS.md`. In short, at threshold 0.5
it caught 42 to 48% of the phishing list and warned on 8.2 to 10.6% of the
legitimate stand-in links (6.6 to 9.2% of deep links); at 0.8 it caught 11.5 to
15.0% and warned on 0.66 to 1.05%.

### Environment note

Docker build containers on this machine needed the full CA bundle of the
network's TLS proxy in `deploy/certs/`, not only the agent proxy's
certificate. This is a property of the test network, not of PhishGuard, and
nothing in the repository was changed for it.

### Not tested this round

- A real Kaggle run of the kit, or training on real data.
- Tree models with real Gmail, Outlook Web or Google Search.
- xgboost on macOS (the wheel needs `libomp`) and Docker on Windows.

## Third round: lr-baseline-v1 model (13 December 2026)

Runs made after integrating the `lr-baseline-v1` model and adding built-in
retraining, on the final `develop` code. Logs are kept with the release notes
as plain text. These numbers replace earlier ones where they differ.

### Test suites

| Suite | Result |
|---|---|
| Backend API (real PostgreSQL 16 and Redis), including 19 new model and retraining tests | **87 passed**, 0 failed |
| Detection engine, including the ML training kit build and parity test | **104 passed** |
| Threat intelligence | **8 passed** |
| Model pipeline | **2 passed** |
| Admin console unit (Vitest), TypeScript check and production build | **14 passed**; typecheck clean; build OK |
| Extension unit (Vitest) and TypeScript check | **26 passed**; typecheck clean |
| Extension end-to-end, real Chromium against a real backend that installed the shipped model at start-up, including 2 new model tests | **24 passed**, 0 failed, 45.6 s |
| Ruff (`F`, `E9`, `B`) on all Python | clean |
| Docker Compose clean install from a `git archive` of the code, **built with `--no-cache`** (plus the network's CA in `deploy/certs/`) | all services healthy; backend log `bundled model lr-baseline-v1: installed`; **smoke test with `--model-cycle`: all 17 checks passed** |
| `phishguard retrain` inside the running container on a 600-row synthetic base dataset | exit 0, `trained_registered`, 480 training and 120 held-out rows, 0 shared domains |

`npm audit` and `pip-audit` were not rerun this round; no dependency changed.

### The artifact

| Check | Result |
|---|---|
| ZIP | 3,109 bytes, 4 entries, 11,707 bytes unpacked; listed and path-checked before unpacking |
| SHA-256 of `model.skops` | `86050738f053e5a83855e6a96183b715789205603ca9e8a01abedae4dc094d0b`, matches the manifest |
| skops untrusted types | none |
| Model | scikit-learn `LogisticRegression`, 35 features, classes [0, 1], saved with scikit-learn 1.10.0 and skops 0.16.0, the server's pinned versions |
| Feature schema | 1.0.0, names and order match the server |
| Server validation (`validate_artifact`) | passes: integrity, schema, metrics, trusted load |
| Explanations | `linear_contribution`; the backend's values were recomputed in the test as coefficient × feature value, in the same order |

### What the backend tests cover

Registration through the API; activation with confirmation; verdicts that
report `trained_model`, the model version and `model_probability` × 100 with
levels from the model thresholds (50 and 80); admin verdict history showing the
model; warn and block actions from policy; allow-list rules still overriding
the model; cached verdicts cleared on activation and on rollback; rollback to
heuristics; a tampered artifact and a pickle renamed `.skops` refused; the
bundled install registering without activating, doing nothing on a second run,
keeping a different model with the same id, and refusing a tampered bundled
model; start-up installing the model; retraining from approved feedback, an
enabled feed and a base dataset with counts by source and no site on both sides
of the split, metrics in the manifest equal to the measured ones, and the new
model activatable with explanations; too little data refused; an existing model
id never overwritten; a malformed base dataset refused; pending feedback and
fixture feeds ignored; True/False flags in a base dataset read as 1/0 and
non-numeric rows skipped; the `retrain` CLI.

### Evaluation on independent data

Nothing was visited. Both lists are URL text only, scored by
`scripts/evaluate_model.py` with the server's own feature extractor and model
loader. "Warned" means a risk level of Suspicious or High, which is what makes
the extension warn or block.

**Data.**

- Phishing: `phishing-links-ACTIVE.txt` from the Phishing.Database project on
  GitHub (MIT licence), downloaded 13 December 2026; 789,054 unique URLs. The
  list has no per-URL dates, and its overlap with PhiUSIIL is not known.
- Legitimate: no recent, formally labelled legitimate URL dataset could be
  reached from the test environment (Tranco, Common Crawl's index and the other
  usual hosts were blocked by its network). As a clearly labelled **proxy**,
  6,675 unique links (3,139 registrable domains) were taken from curated GitHub
  lists: public-apis, free-programming-books and sindresorhus/awesome. It leans
  towards developer sites (14% github.com) and 84% of its links have a path.

**Results at the server's thresholds.**

| Run | Engine | Phishing caught (recall) | Legitimate warned (false-positive rate) | Precision |
|---|---|---|---|---|
| 20,000 phishing (16,900 domains) and 3,636 legitimate (3,139 domains), at most 3 URLs per domain | Model | 18,888 of 20,000 (0.944) | 3,163 of 3,636 (0.870) | 0.857 |
| same | Heuristic rules | 2,607 of 20,000 (0.130) | 31 of 3,636 (0.009) | 0.988 |
| 50,000 phishing sample and all 6,675 legitimate, no cap | Model | 47,775 of 50,000 (0.956) | 6,181 of 6,675 (0.926) | 0.885 |
| same | Heuristic rules | 5,988 of 50,000 (0.120) | 35 of 6,675 (0.005) | 0.994 |

Precision depends on the mix of the two lists, which is not the mix of real
traffic.

**By URL shape (uncapped run), model.** It warned on 37,985 of 37,985 phishing
URLs and **5,640 of 5,640 legitimate URLs that have a path or query**, and on
541 of 1,035 legitimate host-only URLs. The heuristic rules warned on 22 of the
5,640 legitimate links with a path and 13 of the 1,035 host-only ones.

**Why.** In PhiUSIIL, legitimate URLs are almost all home pages, so the model
learned that any path or query means phishing. Its largest weights are
`uses_https` (−17.7), `is_trusted_brand_domain` (+10.0), `subdomain_count`
(−9.9), `query_length` (+6.7), `tld_is_high_abuse` (+6.5) and `path_length`
(+6.3), on raw counts, so a single long path saturates the probability. Links
such as GitHub repositories, Wikipedia articles and Python documentation pages
all scored 99–100.

**Conclusion.** The integration works end to end, but this model would warn on
or block most normal work links. It ships registered and **not active**, and
activating it in production is not recommended. Retraining with legitimate deep
links is the next step.

### Not tested this round

- Real Gmail, Outlook Web and Google Search with the model active (needs
  sign-in to the customer's accounts).
- A Kaggle run of the kit.
- Retraining on real console feedback or a real feed (only synthetic rows).
- Docker on Windows.

## Second review (13 December 2026)

Runs made after the second engineering and security review, on the final
`develop` code. These numbers replace the first-round numbers in the summary
below where they differ.

| Suite | Result |
|---|---|
| Detection engine, including the ML training kit build and parity test | **104 passed**, 0 failed |
| Threat intelligence | **8 passed** |
| Model pipeline | **2 passed** |
| Backend API (real PostgreSQL and Redis), including 8 new regression tests | **68 passed**, 0 failed |
| Extension unit (Vitest) and TypeScript check | **26 passed**; typecheck clean; build OK |
| Admin console unit (Vitest), TypeScript check and production build | **14 passed**; typecheck clean; build OK |
| Extension end-to-end, real Chromium against a real backend | **22 passed**, 0 failed, 22.4 s |
| Ruff (`F`, `E9`, `B`) on all Python | clean |
| `npm audit` (extension and console, all dependencies) | 0 known vulnerabilities |
| `pip-audit` on `deploy/backend/constraints.txt` and the kit's requirements | no known vulnerabilities |
| Docker Compose clean install from the final commit (repository files plus the network's CA in `deploy/certs/`) | all services healthy; **smoke test: all 12 checks passed** (this rebuild reused Docker's layer cache) |

### Regression tests proved against the old code

Each new test was first run against the code before the fix:

- Backend, `backend/tests/test_review_regressions.py`: 5 of the 8 tests failed
  on the old code (cached verdicts and browser rules outliving temporary list
  rules, and blocks enforced in the browser not being recorded). All 8 pass now.
- Extension end-to-end: 7 of the 10 new tests failed on the old code: a
  same-site search wrapper was requested before being checked; repeated blocked
  attempts were not recorded; blocks enforced by the browser were not recorded;
  the temporary rule from Continue stayed in place; a slow check replaced a newer
  page with a warning; and a click was swallowed when messaging the extension
  threw or refused. The other 3 (two webmail look-alike pages and messaging that
  rejects) passed before and after, as expected. All 22 pass now. Logs:
  `review-2/e2e-new-tests-on-old-code.log` and `review-2/e2e-final-run.log` in
  the delivery folder.

The "messaging fails" tests run the built content script in a separate,
extension-free Chromium with a stand-in `chrome` object that throws, rejects
or refuses, because reloading an unpacked extension in headless Chromium
unloads it instead of leaving the old content script behind.

### ML training kit

`ML_TRAINING_KIT.zip` was built from the repository and unpacked into a new
folder with a fresh Python 3.12 virtual environment, installed only from the
kit's `requirements.txt`. In that environment:

- `check_parity.py` passed: 41 URLs, 35 features, schema 1.0.0, copied server
  files unchanged. After a one-line edit to a copied file it failed, as it
  should.
- `featurize.py` on the example input wrote 24 rows, identical to the shipped
  `example_features.csv`.
- `train_example.py` refused the 24-row example without `--allow-small`; with
  `--allow-small --dry-run` it showed a domain-grouped split with no shared
  domains. **No model was fitted.**
- With the `DummyClassifier` toolchain fixture (constant answers, not a model),
  `verify_artifact.py` passed, `predict_example.py` scored URLs, and
  `make_manifest.py` wrote and validated a manifest. A tampered artifact failed
  the SHA-256 check, a pickle file renamed `.skops` was refused, and a
  scikit-learn Pipeline loaded with explanation method `none`, as documented.
- The Kaggle notebook's code cells were run in order in a simulated
  `/kaggle` folder layout, with the fitting cell replaced by the fixture: kit
  discovery, version check, parity, featurising, the 0.5 and 0.8 threshold
  cell, the manifest cell's guard against placeholder text, prediction and
  packaging all worked. It was **not run on Kaggle itself**.

### Real webmail and search sites

- Google Search: one signed-out results page was loaded in a cloud browser.
  Results link through `www.google.com/goto?url=<opaque token>`, not
  `/url?q=`. The extension was not loaded in that browser and no result was
  clicked; see BROWSER_LIMITATIONS.md for what this means.
- Gmail and Outlook on the web: **not tested.** They need signed-in mailboxes,
  and no account was used. Only local look-alike pages with the same link
  patterns were tested.


| Suite | What it exercises | Result | Kind |
|---|---|---|---|
| Detection engine (`detection/`) | URL parsing, all 35 features, sanitising, heuristic rules, thresholds, provider interfaces, skops artifact checks (hash, pickle refusal, path traversal) | **98 passed**, 0 failed, 1.3 s | Unit |
| Threat intelligence (`threat_intelligence/`) | Feed parsers, fixture feed, refusal of private addresses and path escapes | **8 passed**, 0 failed | Unit, offline fixtures |
| Model pipeline (`model_pipeline/`) | Featurising CSVs, manifest creation and checking | **2 passed**, 0 failed | Unit |
| Backend API (`backend/`) | Setup, login, CSRF, roles, lockout, enrolment, device keys and rotation, checks, policy order, cache invalidation, lists, feedback, exports, models lifecycle, settings, audit, retention | **60 passed**, 0 failed, 1 warning, 17 s | Integration against real PostgreSQL 16 and Redis 7 |
| Extension unit (`extension/`, Vitest) | URL unwrapping, policy helpers, cache, message validation | **14 passed**, 0 failed; TypeScript build clean | Unit, browser APIs mocked |
| Admin console (`frontend/`, Vitest) | API client, CSRF header, formatting, setup, sign-in, Models, Retraining, Lists, Dashboard | **14 passed**, 0 failed; TypeScript build clean; production build OK | Unit, network mocked |
| Extension end-to-end (Playwright) | The built extension in real Chromium against a running backend | **12 passed**, 0 unexpected, 0 flaky, 8.8 s | Real browser, real backend |
| Docker Compose install | Fresh clone of `develop`, images built from scratch, smoke test | **All smoke checks passed** | Real containers |

The backend warning is a deprecation notice from pytest-asyncio about
`asyncio_default_fixture_loop_scope`; it does not affect results.

## Mocked versus real

- **Mocked:** extension unit tests mock the `chrome.*` APIs; console tests stub
  `fetch`. They check logic, not browser behaviour.
- **Real:** the backend tests use a real PostgreSQL and Redis. The end-to-end
  tests load the packaged extension into Playwright's Chromium (headless,
  persistent profile, Playwright 1.59 image) and click real links on test pages
  served locally, against a real backend with a real database. The mock
  detection provider is not used there; verdicts come from the heuristic rules.

## Extension end-to-end cases

All 12 passed:

1. A low-risk link opens normally.
2. A high-risk link is stopped before the page loads and cannot be continued.
3. A suspicious link shows a warning, and Continue opens the site once without a loop.
4. A `target=_blank` link shows the warning in the new tab.
5. Ctrl-click and middle-click are checked too.
6. A link added to the page after load is checked.
7. Typing a high-risk address in the address bar ends on the warning page.
8. An administrator block rule is enforced by the browser itself (declarativeNetRequest).
9. A safe link that redirects to a high-risk page is caught after the redirect.
10. A false-positive report reaches the console's review queue.
11. When the server is unreachable, the link is labelled as not checked (never as safe).
12. Checks are recorded in the verdict history.

## Docker Compose verification

Done twice: once on the working copy, and once on a fresh `git clone` of the
pushed branch with `--no-cache` builds.

- All services reached healthy; the one-shot secrets service exited 0.
- `/api/v1/ready` reported the database and Redis up and
  "Not trained — heuristic protection active."
- `scripts/smoke_test.py` passed every check: readiness, setup with the one-time
  token, sign-in with `Secure` and `HttpOnly` cookies, enrolment code, device
  enrolment, three checks with the expected risk levels, refusal of a wrong
  device key, and counts on the dashboard.
- Port 80 redirects with 308; the console carries the CSP and security headers;
  API docs return 404 in production.
- Secrets: generated once and kept across `down` and `up`; not present in
  `docker compose logs` or `docker inspect`; correct owners and modes; the Redis
  password is not on its command line; the database and Redis publish no ports;
  the backend's root file system is read-only.
- Replacing the self-signed certificate with your own, as described in
  INSTALLATION.md, was done and the new certificate was served.
- After sign-in, every console page (Dashboard, Verdict history, Lists,
  False-positive reports, Devices, Models, Retraining, Reports, Settings and the
  not-found page) was opened in Chromium through the gateway. All rendered with
  no browser console errors. Before sign-in the only error is the expected 401.
  This was a render check, not a test of every button on those pages; console
  behaviour is covered by the unit tests listed above and by the API tests.

### A bug this found

The first container smoke test failed: every check returned 500. The brand list
(`detection/phishguard_detection/data/brands.json`) had never been committed,
because a `.gitignore` rule for `data/` also matched the package folder. Local
editable installs hid it. The rule now matches only the top-level `/data/`, the
file is committed, and the fresh-clone run passed.

## Environment notes

- First round: the build machine's network inspects HTTPS, and images were
  built from a temporary copy with changes that were not in the repository.
  Second review: the repository now supports this case (`deploy/certs/`), and a
  clean copy of the repository built and passed the smoke test with nothing
  added but the network's CA certificate in that folder. A machine without HTTPS
  inspection was not available, so a build with that folder empty was not run.
- The end-to-end tests ran against a backend started directly with uvicorn, not
  against the Compose stack.

## Not tested

- Real Gmail and Outlook on the web (look-alike pages only), and clicking real
  Google Search results with the extension loaded.
- Single-page app navigation through the History API, iframes, the context menu
  "Open link in new tab", links opened from other apps, downloads.
- Microsoft Edge and other Chromium browsers; managed (policy) installation of
  the extension; the Chrome Web Store.
- Windows and macOS hosts for Docker Compose.
- Live PhishTank and OpenPhish feeds (no account or licence was used; parsers
  are tested with fixtures).
- A trained model end to end (none exists). Registration, activation and
  rollback are tested with scikit-learn `DummyClassifier` fixtures that give
  constant answers; they prove the loading path, not detection quality.
- Load, soak and multi-worker behaviour.
- The optional sandbox, which is not shipped.
