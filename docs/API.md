# API

Base path: `/api/v1`. All bodies are JSON unless noted. Interactive OpenAPI
docs are served at `/api/docs` only when `PHISHGUARD_ENV` is not `production`.

## Authentication

There are two kinds of caller.

**Browser extensions** use a device API key, sent as
`Authorization: Bearer pgk_<key id>_<secret>`. A key is issued once, by
`POST /api/v1/enroll` in exchange for an enrolment code an administrator
created. The server stores only an HMAC of the secret. Keys can be revoked, or
marked for rotation, in which case the extension must call
`POST /api/v1/devices/self/rotate` before anything else works.

**Console users** sign in with `POST /api/v1/auth/login`. The server sets:

- `pg_session`: HttpOnly, Secure, SameSite=Strict session cookie. Sessions end
  after 30 minutes idle or 12 hours in total.
- `pg_csrf`: a readable cookie. Every request that changes something (POST, PUT,
  PATCH, DELETE) must send its value in the `X-CSRF-Token` header.

After 10 failed sign-ins an account is locked for 15 minutes. Passwords are
hashed with Argon2id and must be at least 12 characters.

### Roles

| Role | Can |
| --- | --- |
| viewer | read the dashboard, verdicts, lists, devices, feedback, feeds, models, settings |
| analyst | everything a viewer can, plus add and remove allow and block rules, review false-positive reports, export reports and datasets, refresh feeds |
| admin | everything, plus users, settings, devices and enrolment codes, feeds, models, audit log |

## Errors

Every error has the same shape:

```json
{"error": {"code": "validation_error", "message": "The request is invalid.",
           "details": {"errors": [{"loc": ["body", "reason"], "msg": "String should have at least 3 characters"}]},
           "request_id": "8f0c..."}}
```

Examples: `validation_error` (422), `missing_api_key`, `invalid_api_key`,
`not_authenticated`, `invalid_credentials`, `key_rotation_required` (401),
`forbidden`, `csrf_failed` (403), `account_locked` (423), `rate_limited` (429,
with `Retry-After`), `duplicate_rule`, `sandbox_unavailable` (409), `not_found` (404),
`internal_error` (500; details are only in the server log, under the request id).
Check the HTTP status and `code`, not the message text.

## Rate limits

Counted per minute in Redis: checks per device (default 600, set in Settings),
false-positive reports per device 20, enrolment per IP 10, sign-in per IP 20,
initial setup per IP 5, requests with a bad API key per IP 30. If Redis is down
the limits are not enforced and checks continue without cache.

## Checking a link

```http
POST /api/v1/check
Authorization: Bearer pgk_...
Content-Type: application/json

{"url": "http://paypal-secure-login.account-verify.test/signin/verify.php?session=1", "trigger": "click", "browser_mode": "alert_only"}
```

`browser_mode` is optional: `alert_only` (the page opens, the browser only
shows an alert) or `enforce` (the browser shows the warning page). It records
what the browser did with the verdict and does not change the verdict. Older
extensions omit it.

`trigger` is one of `click`, `auxclick`, `keyboard`, `navigation`, `address_bar`,
`redirect`, `popup`, `manual`, `unknown`. Response (shortened):

```json
{
  "url": "http://paypal-secure-login.account-verify.test/signin/verify.php?session=[redacted]",
  "hostname": "paypal-secure-login.account-verify.test",
  "risk_level": "high",
  "action": "block",
  "allow_continue": false,
  "decision_source": "heuristic",
  "summary": "The address shows strong signs of phishing.",
  "reasons": ["A known brand name (paypal) appears in front of an unrelated domain (...)", "..."],
  "detection": {
    "mode": "heuristic",
    "label": "Heuristic rules (not a trained model)",
    "provider_version": "heuristic-1.0.0",
    "risk_score": 70.0,
    "score_type": "heuristic_score",
    "explanation_method": "rules",
    "explanations": [
      {"feature": "brand_in_subdomain", "value": true, "contribution": 30.0, "explanation": "..."},
      {"feature": "suspicious_keyword_count", "value": 5, "contribution": 15.0, "explanation": "..."}
    ],
    "feature_schema_version": "1.0.0"
  },
  "threat_intelligence": {"matched": false, "exact": false, "matches": []},
  "policy": {"matched_rules": [], "conflicts": [], "precedence": "Administrator block rules win over everything, ..."},
  "cache": {"hit": false, "ttl_seconds": 300},
  "verdict_id": "b1696d2f-...",
  "checked_at": "2026-12-13T17:14:17.712317+00:00",
  "low_risk_notice": null
}
```

- `risk_level`: `low`, `suspicious`, `high`, `unknown`. `action`: `allow`, `warn`, `block`.
- `decision_source`: `admin_blocklist`, `threat_intel`, `admin_allowlist`, a
  detection mode (`heuristic`, `trained_model`, `test_mock`) or `unavailable`.
  When an allow rule and a block rule both match, the block rule wins and both
  are listed in `policy.conflicts`. An allow rule also beats an exact threat-feed
  match while the Settings option "Allow-list rules override threat-feed matches"
  is on, which is the default.
- `allow_continue` is never true for an administrator block rule.
- `risk_score` is never a percentage. `score_type` says what it is:
  `heuristic_score` (sum of rule weights, 0–100), `model_probability` (model
  output × 100) or `mock_score` (tests only).
- `low_risk_notice` is set on low-risk verdicts: low risk is not a guarantee.
- The stored and returned URL is sanitised: query values, credentials, fragments
  and token-like path segments are replaced with `[redacted]`.

## Lists

`POST /api/v1/blocklist` and `POST /api/v1/allowlist` take:

```json
{"match_type": "host_and_subdomains", "value": "bad.example.test", "reason": "Reported by finance", "expires_at": null}
```

`match_type` is `exact_url`, `exact_host` or `host_and_subdomains`. Removing a
rule is a soft delete (kept for the audit trail; `include_deleted=true` shows
them). Every change invalidates all cached decisions and bumps the extensions'
`blocking_rules_version`, so browsers fetch new block rules on their next sync.

## Paging and filters

`GET /api/v1/verdicts` takes `page`, `page_size` (≤ 200), `risk_level`, `action`,
`source`, `device_id`, `q` (host search), `date_from`, `date_to`, `flagged_only`
and returns `{items, total, page, pages}`. Reports take `date_from` and `date_to`
(at most 366 days apart).

## Endpoints

### Health

| Method | Path | Needs |
| --- | --- | --- |
| GET | `/api/v1/health` | none |
| GET | `/api/v1/ready` | none |

### Extension (device API key)

| Method | Path | Needs |
| --- | --- | --- |
| POST | `/api/v1/enroll` | none |
| POST | `/api/v1/check` | device key |
| POST | `/api/v1/feedback` | device key |
| POST | `/api/v1/verdicts/{verdict_id}/proceeded` | device key |
| GET | `/api/v1/extension/config` | device key |
| GET | `/api/v1/extension/blocking-rules` | device key |
| POST | `/api/v1/devices/self/rotate` | device key |
| GET | `/api/v1/extension/feedback-status/{verdict_id}` | device key |

### Sign-in and users

| Method | Path | Needs |
| --- | --- | --- |
| GET | `/api/v1/auth/setup-status` | none |
| POST | `/api/v1/auth/setup` | none |
| POST | `/api/v1/auth/login` | none |
| POST | `/api/v1/auth/logout` | signed in |
| GET | `/api/v1/auth/me` | signed in |
| POST | `/api/v1/auth/change-password` | signed in |
| GET | `/api/v1/users` | admin |
| POST | `/api/v1/users` | admin |
| PATCH | `/api/v1/users/{user_id}` | admin |

### Verdicts, dashboard and reports

| Method | Path | Needs |
| --- | --- | --- |
| GET | `/api/v1/verdicts` | viewer |
| GET | `/api/v1/verdicts/{verdict_id}` | viewer |
| GET | `/api/v1/analytics` | viewer |
| GET | `/api/v1/reports/summary` | viewer |
| GET | `/api/v1/reports/verdicts.csv` | analyst |

Each verdict carries `browser_mode` (`alert_only`, `enforce` or `null` for
console checks and older extensions). `totals.alert_only` in
`/api/v1/analytics` and `alert_only_flagged` in `/api/v1/reports/summary` count
warn and block verdicts from alert-only browsers, whose pages opened. The
`blocked` and `warned` counts stay server verdicts. `verdicts.csv` ends with a
`browser_mode` column (empty when null).

### Allow and block rules

| Method | Path | Needs |
| --- | --- | --- |
| GET | `/api/v1/allowlist` | viewer |
| POST | `/api/v1/allowlist` | analyst |
| DELETE | `/api/v1/allowlist/{entry_id}` | analyst |
| GET | `/api/v1/blocklist` | viewer |
| POST | `/api/v1/blocklist` | analyst |
| DELETE | `/api/v1/blocklist/{entry_id}` | analyst |
| GET | `/api/v1/policies` | viewer |

### Devices and enrolment codes

| Method | Path | Needs |
| --- | --- | --- |
| GET | `/api/v1/devices` | viewer |
| PATCH | `/api/v1/devices/{device_id}` | admin |
| POST | `/api/v1/devices/{device_id}/revoke` | admin |
| POST | `/api/v1/devices/{device_id}/rotate` | admin |
| GET | `/api/v1/enrollment-codes` | admin |
| POST | `/api/v1/enrollment-codes` | admin |
| DELETE | `/api/v1/enrollment-codes/{code_id}` | admin |

`PATCH /api/v1/devices/{device_id}` takes `{name}` (1 to 120 characters).
Verdicts return it as `device_name`, for past checks too; the change is audited
as `device.renamed`.

### False-positive reports

| Method | Path | Needs |
| --- | --- | --- |
| GET | `/api/v1/feedback` | viewer |
| POST | `/api/v1/feedback/{feedback_id}/review` | analyst |
| GET | `/api/v1/feedback/export` | analyst |

### Threat feeds

| Method | Path | Needs |
| --- | --- | --- |
| GET | `/api/v1/threat-feeds` | viewer |
| POST | `/api/v1/threat-feeds` | admin |
| PATCH | `/api/v1/threat-feeds/{feed_id}` | admin |
| POST | `/api/v1/threat-feeds/{feed_id}/refresh` | analyst |

### Models and retraining

| Method | Path | Needs |
| --- | --- | --- |
| GET | `/api/v1/models` | viewer |
| GET | `/api/v1/models/status` | viewer |
| GET | `/api/v1/models/schema` | viewer |
| POST | `/api/v1/models/scan` | admin |
| POST | `/api/v1/models/{model_id}/activate` | admin |
| POST | `/api/v1/models/{model_id}/rollback` | admin |
| POST | `/api/v1/models/deactivate` | admin |
| GET | `/api/v1/models/onboarding` | viewer |
| GET | `/api/v1/models/enforcement` | viewer |
| POST | `/api/v1/models/enforcement` | admin |
| GET | `/api/v1/models/monitoring?days=7` | viewer |
| GET | `/api/v1/retraining` | viewer |
| POST | `/api/v1/retraining` | admin |
| GET | `/api/v1/retraining/{job_id}` | viewer |
| GET | `/api/v1/retraining/{job_id}/dataset` | analyst |

Each model in `GET /api/v1/models` also has `artifact_format` (`skops`,
`phishguard_tree_json`, `xgboost_json` or `xgboost_char_stack`), `explanation_method`
(`linear_contribution`, `tree_path_contribution` or `tree_shap`, empty if the
model did not load) and `recommended_thresholds` (`null`, or `suspicious`,
`high` from 0 to 1, `selected_on`, `method`). These fields were added in round 4;
no field was removed or renamed. Recommended thresholds are informational: the
model thresholds in `/api/v1/settings` decide.

**Enforcement modes (round 6).** A trained model runs in one of three modes,
stored as `model_enforcement` and shown in `GET /api/v1/models/status`:

- `monitor` (the default for an activation by an administrator): the model scores every check and the result is stored
  on the verdict as `shadow` (model version, risk level, would-be action, score,
  explanations); the heuristic rules decide what the browser sees. The browser
  never receives the shadow result.
- `warn_only` (how a fresh install starts): the model decides, but a `block`
  from the model or the rules becomes `warn`; such verdicts have
  `action_capped: true`.
- `enforce`: the model's verdicts follow the configured actions.

In `warn_only` and `enforce`, a link the heuristic rules rate `high` and the
model does not is decided by the rules (`decision_source: "heuristic"`).

Block-list rules, allow-list rules and exact threat-feed matches apply in
every mode. `POST /api/v1/models/{model_id}/activate` takes
`{confirm: true, reason, apply_recommended_thresholds, enforcement}`, where
`enforcement` is `monitor` (default) or `warn_only`; `enforce` is refused
(422). `POST /api/v1/models/enforcement` takes `{mode, confirm, reason}`;
`enforce` needs `confirm: true` (otherwise 400) and an active model
(otherwise 409). `PUT /api/v1/settings` cannot change the mode (422).
Activation saves the trained-model thresholds in effect, and rollback restores
them; rollback and deactivation return the mode to `monitor`. Every change is
audited. `GET /api/v1/models/onboarding` returns the recommended model, its
evaluation report (as reported by its training run), the suggested thresholds
on the 0 to 100 scale and the current mode. `GET /api/v1/models/monitoring`
counts checks with the model over a period and lists links the model rated
higher than the rules. Verdicts gain `enforcement_mode`, `action_capped`,
`model_would` and, in the detail view, `shadow`.

`GET /api/v1/retraining` returns the jobs plus `training_configured: true`,
`training_status_text` and `retrain_command` (the server command that trains).
`POST /api/v1/retraining` only prepares a dataset; its job ends as
`dataset_ready` or `no_data`. Jobs from `phishguard retrain` end as
`trained_registered`, `insufficient_data` or `failed`.

### Settings and audit

| Method | Path | Needs |
| --- | --- | --- |
| GET | `/api/v1/settings` | viewer |
| PUT | `/api/v1/settings` | admin |
| GET | `/api/v1/system/info` | viewer |
| GET | `/api/v1/audit-logs` | admin |

`browser_mode` in the settings (`enforce`, the default, or `alert_only`) is
what an administrator requires of every browser. It is returned to browsers as
`browser_mode` in the enrolment `config` and in `GET /api/v1/extension/config`.
A browser may enforce on its own, but never drops below this setting.

