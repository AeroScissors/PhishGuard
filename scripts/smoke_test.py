#!/usr/bin/env python3
"""End-to-end smoke test of a running PhishGuard server. Standard library only.

  python3 scripts/smoke_test.py https://localhost --insecure \
      --email admin@example.test [--setup-token TOKEN]

The admin password is read from the PHISHGUARD_SMOKE_PASSWORD environment
variable (never from the command line). With --setup-token it first creates the
initial administrator. It then signs in, creates a one-use enrolment code,
enrols a test device, checks synthetic URLs on reserved .test/.example domains
and reads the dashboard numbers. Nothing outside the server is contacted.
"""
import argparse
import http.cookiejar
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

CASES = [
    ("http://news.example.test/articles/1", {"low"}),
    ("http://paypal-secure-login.account-verify.test/signin/verify.php?session=1", {"high", "suspicious"}),
    ("http://192.0.2.10/login/verify-account.php", {"suspicious", "high"}),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--email", required=True)
    ap.add_argument("--setup-token")
    ap.add_argument("--insecure", action="store_true", help="accept a self-signed certificate")
    ap.add_argument("--model-cycle", action="store_true",
                    help="also activate each shipped model (lr-baseline-v1, xgb-multisource-v1), check one link with it, then roll it back")
    ap.add_argument("--baseline-model", metavar="MODEL_ID",
                    help="scan and exercise an additional logistic regression baseline in a test installation")
    a = ap.parse_args()
    cycle_models = [
        ("lr-baseline-v1", "linear_contribution", False),
        ("xgb-multisource-v1", "tree_shap", True),
    ] if a.model_cycle else []
    if a.baseline_model:
        cycle_models.append((a.baseline_model, "linear_contribution", True))
    password = os.environ.get("PHISHGUARD_SMOKE_PASSWORD", "")
    if not password:
        print("Set PHISHGUARD_SMOKE_PASSWORD", file=sys.stderr)
        return 2

    ctx = ssl.create_default_context()
    if a.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx),
                                         urllib.request.HTTPCookieProcessor(jar))
    base = a.base.rstrip("/")

    def call(method, path, body=None, headers=None):
        h = {"Content-Type": "application/json", **(headers or {})}
        csrf = next((c.value for c in jar if c.name == "pg_csrf"), None)
        if csrf and method != "GET":
            h["X-CSRF-Token"] = csrf
        req = urllib.request.Request(base + path, method=method, headers=h,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with opener.open(req, timeout=15) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    failures = 0

    def expect(label, ok, detail=""):
        nonlocal failures
        print(("PASS " if ok else "FAIL ") + label + (f"  ({detail})" if detail and not ok else ""))
        failures += 0 if ok else 1

    s, ready = call("GET", "/api/v1/ready")
    expect("server ready", s == 200 and ready.get("database") is True, ready)
    expect("detection mode is labelled", ready.get("detection", {}).get("status_text", "") != "", ready.get("detection"))

    if a.setup_token:
        s, body = call("POST", "/api/v1/auth/setup", {"setup_token": a.setup_token, "email": a.email,
                                                       "display_name": "Smoke test admin", "password": password})
        expect("initial administrator created", s == 200, body)
    s, body = call("POST", "/api/v1/auth/login", {"email": a.email, "password": password})
    expect("admin sign-in", s == 200, body)
    session = next((c for c in jar if c.name == "pg_session"), None)
    if base.startswith("https://"):
        expect("session cookie is Secure and HttpOnly", bool(session and session.secure and session.has_nonstandard_attr("HttpOnly")))

    s, body = call("POST", "/api/v1/enrollment-codes", {"label": "smoke test", "max_uses": 1, "expires_in_hours": 1})
    expect("enrolment code created", s == 200 and body.get("code"), body)
    s, dev = call("POST", "/api/v1/enroll", {"enrollment_code": body.get("code", "x" * 8), "device_name": "smoke-test"})
    expect("device enrolled", s == 200 and dev.get("api_key", "").startswith("pgk_"), dev.get("error"))
    auth = {"Authorization": "Bearer " + dev.get("api_key", "")}

    for url, wanted in CASES:
        s, v = call("POST", "/api/v1/check", {"url": url, "trigger": "manual"}, auth)
        expect(f"check {url.split('/')[2]} -> {sorted(wanted)}", s == 200 and v.get("risk_level") in wanted,
               f"{s} {v.get('risk_level')} {v.get('error')}")

    s, body = call("POST", "/api/v1/check", {"url": "http://news.example.test/"}, {"Authorization": "Bearer pgk_0000000000000000_wrong"})
    expect("wrong API key refused", s == 401, s)

    s, an = call("GET", "/api/v1/analytics?days=1")
    expect("dashboard counts the checks", s == 200 and an.get("totals", {}).get("checked", 0) >= len(CASES), an.get("totals"))

    if a.baseline_model:
        s, scan = call("POST", "/api/v1/models/scan", {})
        result = next((r for r in scan.get("results", []) if r.get("model_id") == a.baseline_model), {})
        expect(f"{a.baseline_model} passed artifact scanning", s == 200 and result.get("ok") is True, result)

    s, models = call("GET", "/api/v1/models")
    s_settings, settings_before = call("GET", "/api/v1/settings")
    # A fresh install has the recommended model on in warnings-only mode: turn it off for the cycle, back on after.
    mode_before = settings_before.get("model_enforcement", "monitor")
    active_before = next((m.get("id") for m in models.get("items", []) if m.get("status") == "active"), None)
    if cycle_models and active_before:
        st, resp = call("POST", "/api/v1/models/deactivate", {})
        expect(f"{active_before} turned off for the model cycle", st == 200, resp)
    registered = {m["id"]: m for m in models.get("items", [])}
    for model_id in dict.fromkeys(["lr-baseline-v1", "xgb-multisource-v1", *(m[0] for m in cycle_models)]):
        model = registered.get(model_id, {})
        expect(f"model {model_id} is registered", s == 200 and model.get("compatible"), model)
    for model_id, method, use_suggested in cycle_models:
        model = registered.get(model_id)
        if not model or not model.get("compatible"):
            continue
        body = {"confirm": True, "reason": "smoke test"}
        if use_suggested:
            body["apply_recommended_thresholds"] = True
        st, resp = call("POST", f"/api/v1/models/{model_id}/activate", body)
        expect(f"{model_id} activated in monitoring mode", st == 200
               and resp.get("status", {}).get("model_enforcement") == "monitor", resp)
        st, v = call("POST", "/api/v1/check", {"url": "http://smoke-model-check.example.test/account/verify", "trigger": "manual"}, auth)
        expect(f"{model_id} monitors without deciding", st == 200 and v.get("detection", {}).get("mode") == "heuristic"
               and v.get("enforcement", {}).get("model_enforcement") == "monitor", v.get("detection"))
        st, resp = call("POST", "/api/v1/models/enforcement", {"mode": "enforce", "reason": "smoke test"})
        expect("blocking by the model needs explicit confirmation", st == 400, resp)
        st, resp = call("POST", "/api/v1/models/enforcement", {"mode": "warn_only", "reason": "smoke test"})
        expect(f"{model_id} switched to warnings only", st == 200 and resp.get("mode") == "warn_only", resp)
        st, v = call("POST", "/api/v1/check", {"url": "http://smoke-model-check.example.test/account/verify", "trigger": "manual"}, auth)
        det = v.get("detection", {})
        version = f"{model_id}@{model['model_version']}"
        expect(f"check uses {model_id}", st == 200 and det.get("mode") == "trained_model"
               and det.get("provider_version") == version, det)
        explanations = det.get("explanations") or []
        expect(f"{model_id} verdict is explained", det.get("explanation_method") == method and bool(explanations), det)
        if model_id == a.baseline_model and st == 200:
            print(f"     HTTP {st}, {v.get('action')}, {det.get('provider_version')}")
            if explanations:
                print(f"     {explanations[0]['explanation']}")
            st, saved = call("GET", f"/api/v1/verdicts/{v['verdict_id']}")
            expect(f"{model_id} verdict is in history", st == 200 and saved.get("model_version") == version, saved)
        st, resp = call("POST", f"/api/v1/models/{model_id}/rollback", {})
        expect(f"{model_id} rolled back to rule-based detection",
               st == 200 and resp.get("status", {}).get("detection_mode") == "heuristic", resp)
    if cycle_models and active_before:
        st, resp = call("POST", f"/api/v1/models/{active_before}/activate", {
            "confirm": True, "reason": "smoke test: restore", "enforcement": "warn_only" if mode_before == "enforce" else mode_before})
        if mode_before == "enforce":
            call("POST", "/api/v1/models/enforcement", {"mode": "enforce", "confirm": True, "reason": "smoke test: restore"})
        expect(f"{active_before} turned back on", st == 200, resp)
    if cycle_models and s_settings == 200:
        st, _ = call("PUT", "/api/v1/settings", settings_before)
        expect("settings restored after the model cycle", st == 200, st)

    print(f"\n{'All checks passed' if not failures else str(failures) + ' check(s) failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
