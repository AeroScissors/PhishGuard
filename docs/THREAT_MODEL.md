# Threat model

## What is being protected

- Employees, from opening phishing pages in Chrome or Edge.
- The organisation's PhishGuard server: its admin accounts, rules, device keys
  and the browsing records it keeps.
- The privacy of employees' browsing: the server sees every link they open while
  the extension is active.

## Who might attack, and how

| Attacker | Goal |
| --- | --- |
| Phishing sender | Get a phishing link past the checks. |
| Malicious web page | Trick the extension into allowing a link, or use it to probe the server. |
| Someone on the office network | Read or tamper with traffic between browsers and the server; reach the database. |
| Holder of a stolen device key or enrolment code | Query the server, poison feedback, enrol extra devices. |
| Malicious or careless insider with console access | Allow-list bad sites, read browsing history, disable protection. |
| Supply of a "trained model" file | Run code on the server through a crafted model artifact. |
| Feed operator or anyone in its path | Feed bad data, or use feed downloads to reach internal services. |

## Threats and what addresses them

| Threat | Mitigation | Remaining risk |
| --- | --- | --- |
| Phishing link scores low | Several independent rules, threat feeds, admin block rules, warn on unknown; low risk is labelled as not a guarantee. | Heuristics miss phishing on clean-looking domains and compromised legitimate sites. No model is trained yet. |
| Look-alike domains (homoglyphs, punycode, mixed scripts) | Dedicated features and rules (`brand_homoglyph_match`, `mixed_script_host`, `brand_lookalike_distance`). | Only brands in `brands.json` are recognised. |
| Redirect chains and wrappers | Extension unwraps known redirectors (Google, Outlook Safe Links, Facebook) before checking and re-checks after server redirects. | Unknown wrappers are checked as the wrapper URL; the final page is checked only after the redirect starts loading. |
| Page tries to avoid the click check | Clicks are watched in the capture phase; pages that handle the click themselves fall back to navigation checks. | See [BROWSER_LIMITATIONS.md](BROWSER_LIMITATIONS.md): fallback checks can lose the race with the page load. |
| Page forges messages to the extension | The service worker accepts only messages from its own content scripts and pages; only trusted (`isTrusted`) clicks count; the warning page reads its data from the service worker by a one-time token, not from the URL. | |
| Continue-loop or bypass through the warning page | Approvals are per tab, per URL, for 30 seconds, held in session storage. Admin block rules never offer Continue. | A user can always disable the extension unless it is force-installed by policy. |
| Server unreachable | Link labelled "not checked"; offline behaviour (warn by default) applies; never shown as safe. | If offline behaviour is set to allow, links open unchecked. |
| Network eavesdropping or tampering | HTTPS between browsers, console and server. Extension refuses non-HTTPS servers except on localhost. | The self-signed certificate must be trusted per machine; a CA-issued certificate is recommended. |
| Reaching the database or Redis | Internal Docker network, no published ports, generated passwords. | Anyone with Docker access on the host has full access. |
| Stolen device key | Stored as HMAC; revocable; forced rotation; per-device rate limits; each device's checks are attributable in the console. | A stolen key can check URLs and submit feedback until revoked. |
| Stolen enrolment code | One use by default, 72-hour expiry, revocable, audit entry on every enrolment. | Multi-use codes for mass deployment widen this window; revoke them after rollout. |
| Feedback poisoning | Reports are never used as labels until an analyst approves them; dataset export uses approved reports only. | An analyst can approve wrongly. |
| Insider misuse | Roles; audit log of rule, settings, device, model and user changes; soft-deleted rules keep history. | Administrators can read browsing records and change everything; the audit log is in the same database. |
| Malicious model file | skops with default trusted types, data-only tree JSON or checked XGBoost JSON; no pickle; SHA-256 check on the parsed bytes; verification samples recomputed on load; path checks, explicit activation with confirmation. | A model trained on bad data can still make bad predictions; rollback is available. |
| SSRF through feeds | HTTPS only, public addresses only, size limit, admin-only feed configuration. | The address is checked at download time; the HTTP client then resolves again, so a DNS rebinding race is possible for feed URLs an administrator added. |
| Account takeover of console | Argon2id, lockout, short sessions, SameSite=Strict, CSRF tokens, strict CSP. | No multi-factor authentication or single sign-on yet. |
| Browsing privacy | URL sanitisation before storage, retention limits, optional removal of stored features. | Hostnames and paths of every checked link are stored for the retention period. |

## Out of scope for this release

Email scanning, file or attachment analysis, endpoint protection outside the
browser, browsers other than Chromium-based ones, mobile browsers, and
sandboxed page visits.
