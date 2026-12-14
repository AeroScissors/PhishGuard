from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select

from app.models import AuditLog, Verdict, utcnow
from app.services.model_registry import NOT_TRAINED_STATUS

from .conftest import enroll_device, login, make_user


def check(client, device, url, trigger="click"):
    return client.post("/api/v1/check", json={"url": url, "trigger": trigger}, headers=device["headers"])


def test_check_requires_api_key(client):
    assert client.post("/api/v1/check", json={"url": "https://example.com"}).status_code == 401
    r = client.post("/api/v1/check", json={"url": "https://example.com"}, headers={"Authorization": "Bearer pgk_nothex_secret"})
    assert r.status_code == 401
    r = client.post("/api/v1/check", json={"url": "https://example.com"},
                    headers={"Authorization": "Bearer pgk_0123456789abcdef_" + "A" * 40})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_api_key"


def test_low_risk_check_is_labelled_heuristic(client, device):
    r = check(client, device, "https://www.example.com/docs")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["risk_level"] == "low"
    assert body["action"] == "allow"
    assert body["detection"]["mode"] == "heuristic"
    assert body["detection"]["score_type"] == "heuristic_score"
    assert "not a guarantee" in body["low_risk_notice"]
    assert body["decision_source"] == "heuristic"
    assert "_internal" not in body


def test_high_risk_lookalike_blocks(client, device):
    r = check(client, device, "http://paypa1-secure-login.test/verify/account?user=a@example.com")
    body = r.json()
    assert body["risk_level"] == "high", body
    assert body["action"] == "block"
    assert body["reasons"]
    assert all({"feature", "value", "contribution", "explanation"} <= set(e) for e in body["detection"]["explanations"])


def test_malformed_and_unsupported_urls(client, device):
    for bad in ("not a url at all", "javascript:alert(1)", "ftp://files.example.com/x", "http://", "http://exa mple.com"):
        r = check(client, device, bad)
        assert r.status_code == 200, bad
        body = r.json()
        assert body["risk_level"] == "unknown", (bad, body)
        assert body["action"] in ("warn", "block")
    r = client.post("/api/v1/check", json={"url": "a" * 9000}, headers=device["headers"])
    assert r.status_code == 422
    r = client.post("/api/v1/check", json={"url": "https://example.com", "extra": 1}, headers=device["headers"])
    assert r.status_code == 422


def test_verdict_persisted_sanitised(client, device, db, admin):
    r = check(client, device, "https://user:pass@login.example.org/reset/9f8e7d6c5b4a39281706f5e4d3c2b1a0?token=SECRETVALUE&email=x@example.com#frag")
    vid = r.json()["verdict_id"]
    v = db.get(Verdict, vid)
    assert "SECRETVALUE" not in v.url_sanitized
    assert "pass" not in v.url_sanitized
    assert "frag" not in v.url_sanitized
    assert "x@example.com" not in v.url_sanitized
    detail = admin.get(f"/api/v1/verdicts/{vid}").json()
    assert "SECRETVALUE" not in str(detail)
    listing = admin.get("/api/v1/verdicts", params={"q": "login.example"}).json()
    assert listing["total"] == 1 and listing["items"][0]["device_name"] == "Test laptop"


def test_cache_hit_and_invalidation_on_blocklist(client, device, admin):
    url = "https://shop.example.net/product/42"
    first = check(client, device, url).json()
    assert first["cache"]["hit"] is False
    second = check(client, device, url).json()
    assert second["cache"]["hit"] is True
    assert second["action"] == "allow"
    r = admin.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "shop.example.net", "reason": "incident 12"})
    assert r.status_code == 200, r.text
    third = check(client, device, url).json()
    assert third["cache"]["hit"] is False
    assert third["action"] == "block"
    assert third["decision_source"] == "admin_blocklist"


def test_cache_isolated_per_url(client, device):
    """Different URLs never share a cached verdict (cache poisoning)."""
    a = check(client, device, "https://www.example.com/").json()
    b = check(client, device, "http://paypa1-secure-login.test/verify").json()
    assert a["action"] == "allow" and b["action"] == "block"
    assert check(client, device, "https://www.example.com/").json()["action"] == "allow"


def test_settings_change_invalidates_cache(client, device, admin):
    url = "https://shop.example.net/product/42"
    check(client, device, url)
    s = admin.get("/api/v1/settings").json()
    s["actions"]["low"] = "warn"
    assert admin.put("/api/v1/settings", json=s).status_code == 200
    body = check(client, device, url).json()
    assert body["cache"]["hit"] is False and body["action"] == "warn"


def test_threshold_validation(admin):
    s = admin.get("/api/v1/settings").json()
    s["heuristic_thresholds"] = {"suspicious": 70, "high": 40}
    r = admin.put("/api/v1/settings", json=s)
    assert r.status_code == 422


def test_sandbox_cannot_be_enabled(admin):
    s = admin.get("/api/v1/settings").json()
    s["sandbox_enabled"] = True
    assert admin.put("/api/v1/settings", json=s).status_code == 409


def test_feedback_flow_and_review(client, device, admin, db):
    vid = check(client, device, "http://paypa1-secure-login.test/verify").json()["verdict_id"]
    r = client.post("/api/v1/feedback", json={"verdict_id": vid, "kind": "false_positive", "comment": "our partner"}, headers=device["headers"])
    assert r.status_code == 200 and r.json()["status"] == "pending"
    dup = client.post("/api/v1/feedback", json={"verdict_id": vid, "kind": "false_positive"}, headers=device["headers"])
    assert dup.json()["duplicate"] is True
    # export excludes unreviewed feedback
    export = admin.get("/api/v1/feedback/export", params={"fmt": "jsonl"})
    assert export.status_code == 200 and export.text == ""
    fid = r.json()["feedback_id"]
    rev = admin.post(f"/api/v1/feedback/{fid}/review", json={"decision": "approved", "notes": "confirmed benign"})
    assert rev.status_code == 200 and rev.json()["status"] == "approved"
    export = admin.get("/api/v1/feedback/export", params={"fmt": "csv"})
    lines = export.text.strip().splitlines()
    assert len(lines) == 2 and ",0,false_positive," in lines[1]


def test_feedback_only_for_own_verdicts(client, device, admin):
    vid = check(client, device, "https://www.example.com/").json()["verdict_id"]
    _, other_key = enroll_device(admin, "Other device")
    r = client.post("/api/v1/feedback", json={"verdict_id": vid, "kind": "false_negative"},
                    headers={"Authorization": f"Bearer {other_key}"})
    assert r.status_code == 404


def test_device_revocation_and_rotation(client, device, admin):
    assert admin.post(f"/api/v1/devices/{device['id']}/rotate").status_code == 200
    r = check(client, device, "https://www.example.com/")
    assert r.status_code == 401 and r.json()["error"]["code"] == "key_rotation_required"
    rot = client.post("/api/v1/devices/self/rotate", headers=device["headers"])
    assert rot.status_code == 200, rot.text
    new_key = rot.json()["api_key"]
    assert check(client, device, "https://www.example.com/").status_code == 401  # old key dead
    new = {"headers": {"Authorization": f"Bearer {new_key}"}}
    assert check(client, new, "https://www.example.com/").status_code == 200
    assert admin.post(f"/api/v1/devices/{device['id']}/revoke").status_code == 200
    r = check(client, new, "https://www.example.com/")
    assert r.status_code == 401 and r.json()["error"]["code"] == "device_revoked"


def test_enrollment_code_single_use_and_expiry(client, admin):
    code = admin.post("/api/v1/enrollment-codes", json={"label": "one", "max_uses": 1}).json()["code"]
    assert client.post("/api/v1/enroll", json={"enrollment_code": code, "device_name": "a"}).status_code == 200
    r = client.post("/api/v1/enroll", json={"enrollment_code": code, "device_name": "b"})
    assert r.status_code == 400
    listed = admin.get("/api/v1/enrollment-codes").json()["items"]
    assert "code" not in listed[0] and listed[0]["state"] == "used_up"


def test_enrollment_code_short_lifetime_in_minutes(admin):
    before = utcnow()
    r = admin.post("/api/v1/enrollment-codes", json={"label": "short", "expires_in_minutes": 10})
    assert r.status_code == 200, r.text
    assert timedelta(minutes=9) < datetime.fromisoformat(r.json()["expires_at"]) - before < timedelta(minutes=11)
    for minutes in (4, 61):
        assert admin.post("/api/v1/enrollment-codes", json={"label": "bad", "expires_in_minutes": minutes}).status_code == 422


def test_enrollment_code_defaults_to_hours(admin):
    before = utcnow()
    r = admin.post("/api/v1/enrollment-codes", json={"label": "default"})
    assert r.status_code == 200, r.text
    assert timedelta(hours=71, minutes=59) < datetime.fromisoformat(r.json()["expires_at"]) - before < timedelta(hours=72, minutes=1)


def test_console_check_requires_session_and_csrf(client):
    make_user()
    body = {"url": "https://www.example.com/docs"}
    assert client.post("/api/v1/check-url", json=body).status_code == 401
    adm = login(client, "admin@example.com")
    r = client.post("/api/v1/check-url", json=body)
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
    assert adm.post("/api/v1/check-url", json=body).status_code == 200


def test_console_check_stores_manual_verdict(admin, db):
    r = admin.post("/api/v1/check-url", json={"url": "http://paypa1-secure-login.test/verify/account"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["action"] == "block"
    v = db.get(Verdict, body["verdict_id"])
    assert v.device_id is None and v.trigger == "manual"
    listing = admin.get("/api/v1/verdicts").json()
    assert [item["id"] for item in listing["items"]] == [body["verdict_id"]]


def test_api_key_stored_hashed(client, device, db):
    from app.models import Device

    d = db.get(Device, device["id"])
    secret = device["key"].split("_", 2)[2]
    assert secret not in d.key_hash and device["key"] not in d.key_hash


def test_check_rate_limit(client, device, admin):
    s = admin.get("/api/v1/settings").json()
    s["check_rate_limit_per_minute"] = 10
    admin.put("/api/v1/settings", json=s)
    codes = [check(client, device, f"https://www.example.com/{i}").status_code for i in range(12)]
    assert codes[:10] == [200] * 10 and codes[10] == 429


def test_proceeded_respects_policy(client, device):
    blocked = check(client, device, "http://paypa1-secure-login.test/verify").json()
    r = client.post(f"/api/v1/verdicts/{blocked['verdict_id']}/proceeded", headers=device["headers"])
    assert r.status_code == 409
    assert blocked["allow_continue"] is False


def test_health_and_readiness(client):
    assert client.get("/api/v1/health").json() == {"status": "ok"}
    r = client.get("/api/v1/ready").json()
    assert r["database"] is True
    assert r["detection"]["status_text"] == NOT_TRAINED_STATUS


def test_security_headers(client):
    r = client.get("/api/v1/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"
    assert "strict-transport-security" in r.headers


def test_structured_errors(client):
    r = client.get("/api/v1/does-not-exist")
    assert r.status_code == 404
    assert set(r.json()["error"]) == {"code", "message", "details", "request_id"}


def test_audit_log_records_admin_actions(admin, db):
    admin.post("/api/v1/allowlist", json={"match_type": "host_and_subdomains", "value": "intranet.example.com", "reason": "internal"})
    actions = [a.action for a in db.execute(select(AuditLog)).scalars()]
    assert "allowlist.added" in actions
    logs = admin.get("/api/v1/audit-logs", params={"action": "allowlist"}).json()
    assert logs["total"] == 1


def test_analytics_and_reports(client, device, admin):
    check(client, device, "https://www.example.com/")
    check(client, device, "http://paypa1-secure-login.test/verify")
    a = admin.get("/api/v1/analytics").json()
    assert a["totals"]["checked"] == 2 and a["totals"]["blocked"] == 1
    assert a["detection"]["status_text"] == NOT_TRAINED_STATUS
    s = admin.get("/api/v1/reports/summary").json()
    assert s["total_checks"] == 2 and s["by_action"]["block"] == 1
    csv_text = admin.get("/api/v1/reports/verdicts.csv").text
    assert csv_text.count("\n") == 3
    assert admin.get("/api/v1/reports/summary", params={"date_from": "2026-01-01T00:00:00Z", "date_to": "2025-01-01T00:00:00Z"}).status_code == 422


def test_setup_enrollment_code_cli_single_use_and_replace(client, admin, capsys):
    from app.cli import main

    def new_code(*extra: str) -> str:
        assert main(["enrollment-code", *extra]) == 0
        return capsys.readouterr().out.strip()

    first = new_code()
    second = new_code("--replace")  # PhishGuard Setup run again: the unused first code stops working
    assert client.post("/api/v1/enroll", json={"enrollment_code": first, "device_name": "a"}).status_code == 400
    assert client.post("/api/v1/enroll", json={"enrollment_code": second, "device_name": "b"}).status_code == 200
    assert client.post("/api/v1/enroll", json={"enrollment_code": second, "device_name": "c"}).status_code == 400  # single-use
    listed = {c["label"]: c for c in admin.get("/api/v1/enrollment-codes").json()["items"] if c["state"] == "used_up"}
    assert listed["PhishGuard Setup"]["max_uses"] == 1
    assert main(["enrollment-code", "--hours", "0"]) == 2
