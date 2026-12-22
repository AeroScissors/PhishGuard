"""Trained-model enforcement modes and the console's set-up guide.

Covers: activation always starting in monitoring or warnings-only mode, full
enforcement only by a separate confirmed step, shadow (monitoring) results,
the monitoring summary, admin lists and threat feeds taking precedence in
every mode, role checks, rollback resetting to monitoring, and feedback review
on verdicts made while a model was active. Uses the shipped
xgb-multisource-v1 model and synthetic URLs on reserved domains only.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from app.config import get_settings
from app.db import SessionLocal
from app.models import AuditLog, ThreatFeed, Verdict
from app.services.threat_intel import sync_feed

from .conftest import login, make_user

REPO_MODELS = Path(__file__).resolve().parents[2] / "models"
XGB = "xgb-multisource-v1"
PHISH = "http://secure-login-verify.account-update.test/wp-admin/signin.php?user=a@b.test"
PLAIN = "https://www.example.com/"
FIXTURE_URL = "https://login-portal.phishguard-fixture.test/account/verify"
FIXTURE_HOST_OTHER = "https://login-portal.phishguard-fixture.test/help/contact"


@pytest.fixture(autouse=True)
def _models(monkeypatch):
    root = Path(get_settings().models_dir)
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(get_settings(), "bundled_models_dir", None)
    shutil.copytree(REPO_MODELS / XGB, root / XGB)
    yield root


def _check(client, device, url: str) -> dict:
    r = client.post("/api/v1/check", json={"url": url}, headers=device["headers"])
    assert r.status_code == 200, r.text
    return r.json()


def _activate(admin, **extra) -> dict:
    admin.post("/api/v1/models/scan")
    body = {"confirm": True, "reason": "test", "apply_recommended_thresholds": True, **extra}
    r = admin.post(f"/api/v1/models/{XGB}/activate", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_onboarding_offers_recommended_model_with_validated_thresholds(admin):
    admin.post("/api/v1/models/scan")
    ob = admin.get("/api/v1/models/onboarding").json()
    assert ob["recommended_model_id"] == XGB and ob["state"] == "ready"
    assert ob["suggested_thresholds"] == {"suspicious": 88.1, "high": 98.41}
    assert ob["enforcement"]["mode"] == "monitor" and ob["enforcement"]["applies"] is False
    assert [m["id"] for m in ob["modes"] if m["available_at_activation"]] == ["monitor", "warn_only"]
    model = ob["model"]
    assert model["recommended"] is True
    ind = model["evaluation_report"]["independent_evaluation"]
    # Reported by the training run, shown as reported (never recomputed or rounded up).
    assert abs(ind["at_suspicious"]["recall"] - 0.6708) < 1e-3 and abs(ind["at_suspicious"]["fpr"] - 0.0150) < 1e-3
    assert abs(ind["at_high"]["recall"] - 0.5002) < 1e-3 and ind["targets_met"] is False
    assert "not measured by PhishGuard" in model["evaluation_report_source"]


def test_activation_defaults_to_monitoring_and_records_shadow_result(client, device, admin):
    result = _activate(admin)  # no enforcement given: monitoring
    assert result["status"]["detection_mode"] == "trained_model"
    assert admin.get("/api/v1/models/enforcement").json()["mode"] == "monitor"
    assert admin.get("/api/v1/settings").json()["model_thresholds"] == {"suspicious": 88.1, "high": 98.41}

    body = _check(client, device, PHISH)
    assert body["decision_source"] == "heuristic" and body["detection"]["mode"] == "heuristic"
    assert "monitoring mode" in body["detection"]["label"]
    assert body["enforcement"]["model_enforcement"] == "monitor"
    assert "shadow" not in body and "_internal" not in body  # the browser never sees the model's private result

    v = admin.get(f"/api/v1/verdicts/{body['verdict_id']}").json()
    assert v["enforcement_mode"] == "monitor"
    shadow = v["shadow"]
    assert shadow["model_version"] == f"{XGB}@1.0.0" and shadow["risk_level"] == "high"
    assert shadow["would_action"] == "block" and shadow["score_type"] == "model_probability"
    assert shadow["explanations"] and all(e["explanation"] for e in shadow["explanations"])
    assert shadow["thresholds"] == {"suspicious": 88.1, "high": 98.41}

    _check(client, device, PLAIN)
    summary = admin.get("/api/v1/models/monitoring", params={"days": 7}).json()
    mon = summary["monitoring"]
    assert summary["checks_with_trained_model"] == 2 and mon["checks"] == 2
    assert mon["model_risk_levels"]["high"] >= 1 and mon["model_would_action"]["block"] >= 1
    assert mon["heuristic_decided"] == mon["agree"] + mon["model_stricter"] + mon["model_less_strict"] == 2


def test_warn_only_never_blocks_on_model_alone(client, device, admin):
    _activate(admin, enforcement="warn_only")
    body = _check(client, device, PHISH)
    assert body["decision_source"] == "trained_model" and body["risk_level"] == "high"
    assert body["action"] == "warn" and body["allow_continue"] is True
    assert body["enforcement"] == {"model_enforcement": "warn_only", "label": body["enforcement"]["label"], "action_capped": True}
    with SessionLocal() as db:
        v = db.get(Verdict, body["verdict_id"])
        assert v.action_capped is True and v.enforcement_mode == "warn_only" and v.shadow is None
    assert admin.get("/api/v1/models/monitoring").json()["warnings_only_blocks_downgraded"] == 1


def test_enforce_needs_confirmation_and_an_active_model(client, device, admin):
    r = admin.post("/api/v1/models/enforcement", json={"mode": "enforce", "confirm": True})
    assert r.status_code == 409 and r.json()["error"]["code"] == "no_active_model"
    _activate(admin, enforcement="warn_only")
    r = admin.post("/api/v1/models/enforcement", json={"mode": "enforce"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "confirmation_required"
    r = admin.post("/api/v1/models/enforcement", json={"mode": "enforce", "confirm": True, "reason": "reviewed 2 weeks"})
    assert r.status_code == 200 and r.json()["mode"] == "enforce"
    body = _check(client, device, PHISH)
    assert body["action"] == "block" and body["enforcement"]["action_capped"] is False
    with SessionLocal() as db:
        entry = db.query(AuditLog).filter(AuditLog.action == "model.enforcement_changed").one()
        assert entry.details == {"from": "warn_only", "to": "enforce", "reason": "reviewed 2 weeks"}


def test_activation_cannot_jump_straight_to_enforce(admin):
    admin.post("/api/v1/models/scan")
    r = admin.post(f"/api/v1/models/{XGB}/activate", json={"confirm": True, "enforcement": "enforce"})
    assert r.status_code == 422


def test_settings_form_cannot_change_enforcement(admin):
    _activate(admin)
    s = admin.get("/api/v1/settings").json()
    assert admin.put("/api/v1/settings", json=s).status_code == 200  # unchanged value is fine
    s["model_enforcement"] = "enforce"
    r = admin.put("/api/v1/settings", json=s)
    assert r.status_code == 422 and r.json()["error"]["code"] == "use_enforcement_endpoint"
    assert admin.get("/api/v1/models/enforcement").json()["mode"] == "monitor"


def test_rollback_and_deactivate_reset_to_monitoring(client, device, admin):
    _activate(admin, enforcement="warn_only")
    admin.post("/api/v1/models/enforcement", json={"mode": "enforce", "confirm": True})
    r = admin.post(f"/api/v1/models/{XGB}/rollback")
    assert r.status_code == 200 and r.json()["rolled_back_to"] is None
    assert admin.get("/api/v1/models/enforcement").json()["mode"] == "monitor"
    assert _check(client, device, PHISH)["detection"]["mode"] == "heuristic"
    # Re-activating does not bring enforcement back.
    _activate(admin)
    assert _check(client, device, PHISH)["decision_source"] == "heuristic"
    admin.post("/api/v1/models/enforcement", json={"mode": "warn_only"})
    assert admin.post("/api/v1/models/deactivate").status_code == 200
    assert admin.get("/api/v1/models/enforcement").json()["mode"] == "monitor"


@pytest.mark.parametrize("mode", ["monitor", "warn_only", "enforce"])
def test_admin_lists_and_threat_feeds_apply_in_every_mode(client, device, admin, mode):
    _activate(admin, enforcement="monitor" if mode == "monitor" else "warn_only")
    if mode == "enforce":
        admin.post("/api/v1/models/enforcement", json={"mode": "enforce", "confirm": True})
    with SessionLocal() as db:
        feed = db.get(ThreatFeed, "local-fixture")
        feed.enabled = True
        db.commit()
        assert sync_feed(db, feed)["ok"]

    # Block list wins over a model that rates the site low, and is never capped.
    admin.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "www.example.com", "reason": "test"})
    b = _check(client, device, PLAIN)
    assert b["decision_source"] == "admin_blocklist" and b["action"] == "block" and b["allow_continue"] is False

    # Allow list wins over a model that rates the link high.
    admin.post("/api/v1/allowlist", json={"match_type": "host_and_subdomains", "value": "account-update.test", "reason": "test"})
    a = _check(client, device, PHISH)
    assert a["decision_source"] == "admin_allowlist" and a["action"] == "allow"

    # An exact threat-feed match is policy, not model output: it blocks even in warnings-only mode.
    t = _check(client, device, FIXTURE_URL)
    assert t["decision_source"] == "threat_intel" and t["action"] == "block" and t["enforcement"]["action_capped"] is False

    # A feed match on the same host raises the verdict to at least Suspicious.
    h = _check(client, device, FIXTURE_HOST_OTHER)
    assert h["risk_level"] in ("suspicious", "high") and h["action"] in ("warn", "block")
    assert h["threat_intelligence"]["matched"] is True
    if mode == "warn_only":
        assert h["action"] == "warn"


def test_roles_for_enforcement_and_onboarding(client, admin):
    admin.post("/api/v1/models/scan")
    make_user("viewer@example.com", "viewer")
    make_user("analyst@example.com", "analyst")
    viewer = login(client, "viewer@example.com")
    assert viewer.get("/api/v1/models/onboarding").status_code == 200
    assert viewer.get("/api/v1/models/monitoring").status_code == 200
    assert viewer.post("/api/v1/models/enforcement", json={"mode": "warn_only"}).status_code == 403
    analyst = login(client, "analyst@example.com")
    assert analyst.post(f"/api/v1/models/{XGB}/activate", json={"confirm": True}).status_code == 403
    assert analyst.post("/api/v1/models/enforcement", json={"mode": "enforce", "confirm": True}).status_code == 403


def test_unauthenticated_requests_are_refused(client):
    for method, url in (("GET", "/api/v1/models/onboarding"), ("GET", "/api/v1/models/monitoring"),
                        ("GET", "/api/v1/models/enforcement"), ("POST", "/api/v1/models/enforcement")):
        r = client.request(method, url, json={"mode": "enforce", "confirm": True} if method == "POST" else None)
        assert r.status_code in (401, 403), (url, r.status_code)


def test_false_positive_report_on_model_verdict_is_reviewed_and_exported(client, device, admin):
    _activate(admin, enforcement="warn_only")
    body = _check(client, device, PHISH)
    r = client.post("/api/v1/feedback", json={"verdict_id": body["verdict_id"], "kind": "false_positive",
                                              "comment": "our supplier portal"}, headers=device["headers"])
    assert r.status_code in (200, 201), r.text
    fid = r.json()["feedback_id"]
    pending = admin.get("/api/v1/feedback", params={"status": "pending"}).json()["items"]
    item = next(f for f in pending if f["id"] == fid)
    assert item["kind"] == "false_positive"
    assert "verdict" not in item or item["verdict"]["decision_source"] == "trained_model"
    # Unreviewed feedback is never exported as a training label.
    assert "supplier" not in admin.get("/api/v1/feedback/export", params={"fmt": "jsonl"}).text
    rev = admin.post(f"/api/v1/feedback/{fid}/review", json={"decision": "approved", "notes": "confirmed benign"})
    assert rev.status_code == 200, rev.text
    export = admin.get("/api/v1/feedback/export", params={"fmt": "jsonl"}).text
    assert body["verdict_id"] in export or "account-update.test" in export


def test_rollback_restores_the_previous_models_thresholds(_models, client, device, admin):
    """Found in the live QA run: rolling back a retrained model left its thresholds in place,
    so the restored model ran with someone else's thresholds."""
    shutil.copytree(REPO_MODELS / "lr-baseline-v1", _models / "lr-baseline-v1")
    _activate(admin)
    assert admin.get("/api/v1/settings").json()["model_thresholds"] == {"suspicious": 88.1, "high": 98.41}
    # Hand-set thresholds for the second model.
    r = admin.post("/api/v1/models/lr-baseline-v1/activate", json={"confirm": True, "reason": "test"})
    assert r.status_code == 200, r.text
    s = admin.get("/api/v1/settings").json()
    s["model_thresholds"] = {"suspicious": 30.0, "high": 70.0}
    assert admin.put("/api/v1/settings", json=s).status_code == 200
    r = admin.post("/api/v1/models/lr-baseline-v1/rollback")
    assert r.status_code == 200 and r.json()["rolled_back_to"] == XGB
    assert admin.get("/api/v1/settings").json()["model_thresholds"] == {"suspicious": 88.1, "high": 98.41}
    with SessionLocal() as db:
        last = db.query(AuditLog).filter(AuditLog.action == "model.rolled_back").order_by(AuditLog.id.desc()).first()
        assert last.details["model_thresholds"]["to"] == {"suspicious": 88.1, "high": 98.41}
    assert _check(client, device, PHISH)["detection"]["mode"] == "heuristic"  # back in monitoring mode


def test_a_high_rating_from_the_rules_still_warns_when_the_model_disagrees(client, device, admin):
    _activate(admin, enforcement="warn_only")
    s = admin.get("/api/v1/settings").json()
    s["model_thresholds"] = {"suspicious": 99.999, "high": 100}  # the model lets everything pass
    assert admin.put("/api/v1/settings", json=s).status_code == 200
    body = _check(client, device, "http://secure-login.paypal.com.verify-account.example/webscr?cmd=_login")
    assert body["decision_source"] == "heuristic" and body["risk_level"] == "high" and body["action"] == "warn", body
    assert body["enforcement"]["action_capped"] is True and len(body["reasons"]) >= 2
    assert _check(client, device, PLAIN)["detection"]["mode"] == "trained_model"


def test_rename_puts_the_persons_name_in_verdict_history(client, device, admin):
    _check(client, device, PLAIN)
    device_id = admin.get("/api/v1/devices").json()["items"][0]["id"]
    assert admin.patch(f"/api/v1/devices/{device_id}", json={"name": " Priya Sharma "}).json()["name"] == "Priya Sharma"
    assert admin.get("/api/v1/verdicts").json()["items"][0]["device_name"] == "Priya Sharma"
    for bad in ("", "  ", "a\nb", "x" * 121):
        assert admin.patch(f"/api/v1/devices/{device_id}", json={"name": bad}).status_code == 422
    assert admin.patch("/api/v1/devices/missing", json={"name": "A"}).status_code == 404
    make_user("rename-viewer@example.com", "viewer")
    viewer = login(client, "rename-viewer@example.com")
    assert viewer.patch(f"/api/v1/devices/{device_id}", json={"name": "A"}).status_code == 403
