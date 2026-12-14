# Scoped local security audit

Date/source/status definitions: LOCAL_QA_REPORT.md. **Passed for the checks
performed; partially supported as an overall security assessment.** All dynamic
tests targeted local controlled infrastructure. No third-party service was
attacked and no active phishing URL was visited.

## Controls checked

| Area | Status | Evidence and limits |
|---|---|---|
| Authentication / roles | Passed | Inspected deps.py, auth/admin/public routers; local backend role, key, revocation and last-admin tests; anonymous devices endpoint returns 401 |
| Passwords / sessions | Passed | Argon2id, HMAC session storage; Secure/HttpOnly/SameSite cookies verified by smoke tests; lockout tests; password-change UI submission not tested |
| CSRF | Passed | State-changing admin routes require session-bound token; missing token returned 403; backend tests |
| XSS | Passed scoped review | React text rendering, warning-page text handling, CSP; no dangerous HTML/eval sinks found in inspected application source; not an exhaustive browser fuzz campaign |
| SQL injection | Passed scoped review | Parameterized SQLAlchemy application queries and escaped search patterns; no attacker-supplied SQL execution found |
| SSRF / DNS rebinding | Passed fix | No URL-page fetching in detection. Feeds use HTTPS, validate every connection's complete DNS answer set, connect to numeric public IPs, preserve TLS hostname/SNI and reject private redirects; 11 provider tests |
| Model loading | Passed | Hash/schema/format validation, data-only tree/XGBoost JSON, restricted skops types; malicious/tampered artifact regression suites |
| Cache / policy | Passed controlled tests | Activation, settings/rule changes and expiry invalidation tests; rapid-click history fix; single-worker deployment only, no distributed-outage consistency claim |
| Redis outage rate limits | Passed | Explicit injected-outage regression reaches 429 after the configured count; pre-existing per-process fallback retained |
| CORS / headers | Passed | No Access-Control-Allow-Origin for untrusted origin; HTTPS/CSP/HSTS/nosniff/frame denial/referrer controls captured in performance.json |
| Sensitive URL handling | Passed scoped review | Queries redacted in verdict storage; full URL still sent to trusted PhishGuard server in memory, which remains a privacy limitation; feed vectors stored before redaction without raw URLs |
| Secrets | Passed scoped checks | Generated unique secrets, min length 43; restrictive Docker file modes; no values copied to reports; source-history pattern scan of 34 commits (excluding model artifacts) found 0 private-key/AWS/GitHub token patterns; not a complete entropy-based secrets audit |
| Docker | Passed after hardening | Only gateway publishes ports; DB/Redis internal network; backend/gateway/Redis non-root, read-only root, all capabilities dropped and no-new-privileges; PostgreSQL uses its standard privileged initialization entrypoint |
| Browser permissions | Passed source review; actual Chrome blocked | MV3 storage, DNR, webNavigation, read-only webRequest, alarms and broad host access needed for link checks; no history/cookies/tabs permission; actual Chrome permission prompt/worker inspection pending |

The feed transport uses HTTPcore's documented custom network-backend interface
([reference](https://www.encode.io/httpcore/network-backends/)). HTTPX does not
accept a network backend directly, so the small transport adapter replaces its
pool; pinned dependencies and regression tests cover that integration. Outbound
environment proxies are intentionally ignored for feed downloads so they cannot
bypass destination validation. This is a deployment limitation for proxy-only
networks, not a reason to disable TLS validation.

## Automated audit results

| Command | Result |
|---|---|
| `.venv\Scripts\python -m ruff check .` | Passed, repository E/F/B/security rules clean |
| `pip_audit -r deploy/backend/constraints.txt --no-deps --disable-pip --cache-dir <TEMP cache>` | Passed, no known vulnerabilities in all explicitly pinned runtime packages |
| `npm audit --json` in extension | Passed, 0 vulnerabilities including development dependencies |
| `npm audit --json` in frontend | Passed, 0 vulnerabilities including development dependencies |
| Local runtime assertions | Passed after Redis hardening; before/after evidence retained |

The initial Windows audit attempt tried to resolve Linux-only uvloop and failed;
the Linux attempt initially lacked a writable default cache. The final audit
queries every fully pinned package without installation and uses an explicit
writable cache. These environment errors were not treated as clean audits.
Container OS package/image CVE scanning and an external penetration test were
**Not tested**. A clean dependency audit is time-specific and does not prove the
absence of vulnerabilities.

Known risks remain: a user-removable extension, full query strings in transit
to this server, no MFA/SSO, per-process Redis fallback, after-start navigation
coverage, lexical browser/server edge differences and a model below its desired
recall/false-positive targets. See CHROME_COMPATIBILITY_REPORT.md. No security
control was weakened to turn a failing acceptance check into a pass.
