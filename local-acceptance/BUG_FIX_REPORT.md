# Confirmed defects and fixes

Date/source/status definitions: LOCAL_QA_REPORT.md. **Passed** for the fixes
below. Before-fix failures are retained in test-results; no historical cloud
results are used as proof.

| Defect and reproduction | Fix | Regression/evidence |
|---|---|---|
| Feed URL validated via DNS, then HTTP transport resolved the hostname again | Connect only to validated numeric public addresses; original hostname retained for TLS/SNI; reject mixed public/private answers; no environment proxy bypass | dns-before.log fails numeric-connection assertion; dns-after.log passes 11 tests including unchanged TLS verification and private redirect rejection; commit 88f2911 |
| Training exports recomputed feed features from redacted query/path values | Capture schema-tagged feature vectors at feed ingestion; migration 0005; export/retrain from vectors; exclude legacy rows until resync without storing raw URLs | feed-parity-before.log fails; feed-parity-after.log passes; Linux backend regression also passed; commit 40249b9 |
| Repeated blocked clicks within five seconds could reuse a verdict and disappear from history | No warning/block cache; real clicks bypass prefetch/in-flight reuse for a separate record | rapid-before.log fails; 27 extension units pass; E2E repeated-click test passes without 5.5 s sleep; commit a25aff2 |
| Monitoring E2E assumed destination rendering meant the asynchronous verdict was already stored | Poll for the observable history record before asserting/closing the page | first E2E 26/27, fresh corrected E2E 27/27; no retries/timeouts increased; commit a25aff2 |
| Persistent sidebar kept saying heuristic after activation | Refresh on successful model mutations and route changes | sidebar-before.log fails; frontend regression passes; actual Chrome warnings-only/monitoring status updates verified; commit 0feb834 |
| Recommended 88.10/98.41 settings invalid under HTML integer step | Fractional threshold inputs retain min/max with step=any | threshold-before.log fails; regression passes; actual Chrome saved 88.11 and restored 88.10 without rounding; commit 92e868e |
| Settings form compared edits with its original load after a successful save, preventing restoration of the original value | Update the saved-data baseline from the server response | settings-baseline-before.log fails; regression passes; actual Chrome consecutive save/restore succeeds without reload; commit 92e868e |
| Mobile monitoring URLs collapsed into a roughly 59.8 px column and very tall rows | Minimum 220 px link column within the existing horizontal table scroller | mobile-table-before.log fails geometry assertion; console-layouts-final.log passes at 220 px with no page overflow; commit fcd589c |
| Redis deployment did not match SECURITY.md's capability/no-new-privileges claims | Read-only root filesystem, all capabilities dropped, no-new-privileges; existing writable /tmp retained | runtime-security-before.log fails; after.log passes; Redis healthy after recreation; commit 225841c |
| Installation guide listed only the old LR startup model; known limitations incorrectly said Redis rate limiting stops | Document both startup models, recommended model, existing per-process limiter, current feed-vector and cache behavior; add Windows trust/unpacked-folder steps to README | Verified fresh install and regression evidence; documentation-only changes |

All application changes stay on the local QA branch. No broad model training
experiment, security-control bypass or automatic model blocking was added.
The separate small candidate checks only the required retraining workflow.

Unfixed/remaining limitations: real-site compatibility, unsupported navigation
flows, lexical browser/server normalization edge cases, known model false
warnings and incomplete independent recall. These are explicit acceptance gaps,
not claimed fixes. Redis fallback is per process and not distributed.
