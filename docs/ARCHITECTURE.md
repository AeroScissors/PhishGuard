# Architecture

PhishGuard checks links before people open them. A browser extension asks a
self-hosted server about each link; the server answers from the link text, the
organisation's own allow and block rules, and optional threat feeds. The server
never visits the link.

## Components

```
 Browser (Chrome/Edge, MV3 extension)              Docker host
 ┌──────────────────────────────┐        ┌─────────────────────────────────────────────┐
 │ content script: link clicks  │        │ gateway (nginx, TLS)                        │
 │ service worker: checks,      │ HTTPS  │   /        admin console (React build)      │
 │   cache, DNR block rules,    ├───────►│   /api/    proxy to backend                 │
 │   warning page               │        │                                             │
 └──────────────────────────────┘        │ backend (FastAPI, uvicorn)                  │
                                         │   detection engine  (phishguard_detection)  │
 Admin's browser ──── HTTPS ────────────►│   threat intel      (phishguard_ti)         │
                                         │   policy, audit, reports, model registry    │
                                         │        │                    │               │
                                         │   PostgreSQL 16        Redis 7 (cache,      │
                                         │   (internal network)   rate limits)         │
                                         └─────────────────────────────────────────────┘
```

| Folder | What it is |
| --- | --- |
| `detection/` | Python package `phishguard_detection`: URL parsing, the versioned feature schema (63 features), heuristic rules, providers (heuristic, scikit-learn, mock for tests), model artifact checks. No network access. |
| `threat_intelligence/` | Python package `phishguard_ti`: feed parsers for OpenPhish and PhishTank, a synthetic fixture feed for tests, address checks for feed downloads. |
| `backend/` | FastAPI application `app`: extension API, admin API, auth and roles, policy, caching, audit log, reports, model registry, retention, Alembic migrations, operator CLI `phishguard`. |
| `model_pipeline/` | Offline helper `phishguard-pipeline`: prints the schema, turns a labelled URL CSV into features, writes and checks model manifests. It does not train anything. |
| `extension/` | Manifest V3 extension in TypeScript: link interception, navigation fallbacks, declarativeNetRequest block rules, warning page, options, popup. |
| `frontend/` | Admin console: React 19, TypeScript, Vite, Tailwind CSS 4. |
| `deploy/` | Dockerfiles, nginx config, first-start secret generation, Redis start script. |
| `sandbox/` | Design note only. No sandbox is shipped. |
| `scripts/` | `smoke_test.py` for a running server. |

## How a link is checked

1. **Click.** The content script sees a trusted click on an outbound link, cancels
   the default navigation (unless the page handled the click itself) and sends the
   URL to the service worker. Other routes in are covered by fallbacks; see
   [EXTENSION.md](EXTENSION.md) and [BROWSER_LIMITATIONS.md](BROWSER_LIMITATIONS.md).
2. **Local answers first.** Administrator block rules are already installed as
   declarativeNetRequest redirect rules, so the browser itself stops those
   navigations. Recent verdicts come from the extension's cache.
3. **Server check.** `POST /api/v1/check` with the device's API key. The backend:
   - parses and normalises the URL, extracts the feature vector (schema 1.0.0),
   - looks for a cached decision in Redis (keyed by an HMAC of the normalised URL),
   - applies policy in this order: **admin block → threat intelligence → admin allow → detection**,
   - runs the active detection provider: heuristic rules unless a trained model is activated,
   - stores a sanitised verdict (no query values, credentials or fragments) and returns
     risk level, action, reasons, signals with contributions, and where the decision came from.
4. **Action.** `allow` opens the link. `warn` and `block` show the extension's
   warning page with the hostname, risk, reasons and source. Continue is offered
   only for `warn`, or for `block` when an administrator allows it.
5. **No answer.** A check that times out is sent once more. If there is still no
   answer, or the server cannot be reached, the link is labelled "not checked"
   and the offline setting (warn by default) decides. A failed check is never
   reported as a pass.

## Risk and action are separate

Risk levels: **Low risk, Suspicious, High risk, Unknown**. Actions: **Allow, Warn,
Block**. The action map in Settings decides which action each risk level gets
(defaults: low → allow, suspicious → warn, high → block, unknown → warn). Low risk
never means "safe"; verdicts carry a notice saying so.

## Detection modes

| Mode | Score | Default thresholds | When |
| --- | --- | --- | --- |
| Heuristic rules | `heuristic_score`, 0–100 sum of rule weights. Not a probability. | suspicious ≥ 30, high ≥ 60 | Always available; the default. |
| Trained model | `model_probability`, the model's output × 100 | suspicious ≥ 50, high ≥ 80 | When an active model decides (warnings-only, the default at install, or full enforcement). A fresh install starts at suspicious ≥ 98, high ≥ 98.41. |
| Test mock | `mock_score` | n/a | Tests only. Refused when `PHISHGUARD_ENV=production`. |

While no model is active, every status surface reads
**"Trained model off — heuristic rules decide."** The install ships two models,
`lr-baseline-v1` and `xgb-multisource-v1`, registered at start-up. A fresh
install also turns `xgb-multisource-v1` on in warnings-only mode: it decides,
a link the heuristic rules rate High is flagged too, and neither blocks (see
[Model integration](MODEL_INTEGRATION.md)).

## Data stores

- **PostgreSQL**: users, sessions, devices (API key HMACs), enrolment codes
  (HMACs), allow and block rules, verdicts, feedback, feeds and indicators, model
  registry, runtime settings, audit log. Schema managed by Alembic.
- **Redis**: decision cache, rate-limit counters, cache generation numbers used
  to invalidate every cached decision when rules, feeds, settings or the active
  model change, and short locks for background jobs. Redis holds nothing that
  must survive a restart. If it is down, checks still work without cache.
- **`/data` volume**: setup token (deleted after first admin), model directories,
  dataset exports.

## Background work

One thread in the backend refreshes enabled threat feeds on their interval and
purges data past its retention period every six hours. Redis locks stop two
processes doing the same job.
