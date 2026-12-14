# Final local acceptance checklist

Date: 14 December 2026. Base 9c605c2; application source fcd589c.
**Decision: conditional local acceptance only. Full Cehpoint submission sign-off
is not complete while actual Chrome extension / real-site checks remain open.**
Status definitions and exact source hashes: LOCAL_QA_REPORT.md.

| Mandatory requirement | Status | Local evidence |
|---|---|---|
| URL-only versioned feature extraction | Passed | 127 detection tests; 63 stored features on live verdict |
| Trained explainable classifier | Passed functional integration | xgb-multisource-v1 actually loaded, model inference and TreeSHAP verified; quality targets remain unmet historically and were not reevaluated |
| API key authentication, rate limiting and caching | Passed | Backend tests, 401/403 checks, Redis-outage 429 regression, 20/20 warmed hits |
| Allow/block overrides | Passed controlled infrastructure | Created via actual Chrome; backend and bundled-extension policy tests; block precedence maintained |
| Chromium extension supported clicks/warnings | Passed in bundled Chromium; actual Chrome blocked | 27 real bundled-browser E2E cases; manual actual Chrome installation pending |
| Verdict history/top domains/policy/feedback/devices/models | Partially supported | All pages visited in actual Chrome, key flows and exports exercised; not every UI path tested |
| Retraining/evaluation before activation | Passed | Documented CLI, 1,001 rows including approved feedback, domain-disjoint train/validation/test, comparison with active model; candidate registered inactive |
| Clean README-only installation path | Passed local Windows run | Fresh clone/build, secure browser setup, migrations/models, corrected README trust and extension steps, isolated fresh-volume 29/29 smoke |
| Persistence on normal restart | Passed | Before/after count and active-model snapshots identical |
| Real Google/Gmail/Outlook/GitHub/Wikipedia/Docs/Drive/Microsoft compatibility | Not tested / blocked | Requires installed actual Chrome extension; webmail also needs dedicated accounts and permission |
| Unavoidable MV3 coverage accurately disclosed | Partially supported | Before-click vs after-start flow table; iframe/SPA/download gaps remain |
| Security review/dependency audits | Passed scoped checks | Ruff, pip-audit, both npm audits; DNS pinning, Redis hardening, no exposed data ports; not a full penetration test |
| Accessibility and every button/error/pagination state | Partially supported | Basic forms, dialogs, filters and responsive checks; full keyboard/screen-reader campaign and all account/destructive controls not tested |
| Model meets desired detection targets | Not tested locally | Historical independent metrics below target; no universal phishing-detection or website-safety guarantee |
| Release rules | Passed | Dedicated local branch; logical commits; no main merge, push or release |

## Independent regression results

| Suite | Local result |
|---|---|
| Detection | 127 passed |
| Backend | 121 passed, including feed parity and Redis fallback |
| Threat intelligence | 11 passed, including numeric connection/TLS/private-answer checks |
| Model pipeline | 2 passed |
| Combined Linux Python | 261 passed, 1 upstream deprecation warning, 146.13 s |
| Native Windows initial Python | 136+118 passed, two platform-specific failures retained; resolved testing on target Linux runtime |
| Extension unit | 27 passed; TypeScript check and ZIP build passed |
| Frontend unit | 22 passed; TypeScript/production build passed |
| Bundled-Chromium E2E | Fresh-backend corrected run: 27 passed, 27.6 s |
| Fresh-volume installation smoke | 29/29 passed, including setup/model cycle; previous report's 30 count not claimed |
| Live responsive console capture | 18 screenshots, no page overflow/pageerror; 220 px mobile link column |

## End state

- Running at https://localhost/ with generated credentials and trusted local TLS.
- `xgb-multisource-v1`, monitoring only, thresholds 88.10 / 98.41.
- `xgb-local-qa-candidate` registered and inactive; no automatic activation.
- Only synthetic verdict traffic, policies and controlled approved QA feedback
  were generated. Real labelled data was processed as URL text only.
- Complete actual Chrome extension installation and remaining compatibility
  checks before closing final acceptance. No signed-in private content was used.
