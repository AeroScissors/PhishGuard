"""Regression tests for problems found in the second engineering review.

Each test names the behaviour that was wrong before the fix.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from app.models import ListEntry

from .test_check_api import check
from .test_models_and_feeds import _fixture_model

URL = "https://shop.example.net/product/42"


def _soon(seconds: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def test_cached_verdict_does_not_outlive_a_temporary_block_rule(client, device, admin):
    """Before: a verdict cached while a temporary rule was active stayed cached for
    the full cache TTL (300 s) after the rule expired."""
    r = admin.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "shop.example.net",
                                              "reason": "temporary incident", "expires_at": _soon(3)})
    assert r.status_code == 200, r.text
    first = check(client, device, URL).json()
    assert first["action"] == "block"
    assert first["cache"]["ttl_seconds"] <= 3
    assert check(client, device, URL).json()["cache"]["hit"] is True
    time.sleep(3.5)
    after = check(client, device, URL).json()
    assert after["cache"]["hit"] is False
    assert after["action"] == "allow" and after["decision_source"] == "heuristic"


def test_cached_verdict_does_not_outlive_a_temporary_allow_rule(client, device, admin):
    risky = "http://paypa1-secure-login.test/verify"
    r = admin.post("/api/v1/allowlist", json={"match_type": "exact_host", "value": "paypa1-secure-login.test",
                                              "reason": "vendor test window", "expires_at": _soon(3)})
    assert r.status_code == 200, r.text
    assert check(client, device, risky).json()["action"] == "allow"
    time.sleep(3.5)
    after = check(client, device, risky).json()
    assert after["cache"]["hit"] is False
    assert after["action"] == "block"


def test_expired_block_rule_leaves_browser_rules_and_changes_version(client, device, admin):
    """Before: the browser rule-set version ignored expiry, so extensions kept an
    expired block rule enforced in the browser indefinitely."""
    admin.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "shop.example.net",
                                          "reason": "temporary incident", "expires_at": _soon(2)})
    before = client.get("/api/v1/extension/blocking-rules", headers=device["headers"]).json()
    assert any(x["value"] == "shop.example.net" for x in before["rules"])
    cfg_before = client.get("/api/v1/extension/config", headers=device["headers"]).json()
    time.sleep(2.5)
    after = client.get("/api/v1/extension/blocking-rules", headers=device["headers"]).json()
    assert not any(x["value"] == "shop.example.net" for x in after["rules"])
    assert after["version"] != before["version"]
    cfg_after = client.get("/api/v1/extension/config", headers=device["headers"]).json()
    assert cfg_after["blocking_rules_version"] != cfg_before["blocking_rules_version"]
    assert cfg_after["policy_version"] != cfg_before["policy_version"]


def test_policy_version_changes_with_every_kind_of_policy_change(client, device, admin, db):
    """The extension clears its own verdict cache when this value changes, so it
    must change for list, settings, model and feed changes."""
    def pv():
        body = check(client, device, URL).json()
        cfg = client.get("/api/v1/extension/config", headers=device["headers"]).json()
        assert body["policy_version"] == cfg["policy_version"]
        return body["policy_version"]

    seen = [pv()]
    # list change
    rule = admin.post("/api/v1/allowlist", json={"match_type": "exact_host", "value": "a.example.net", "reason": "review test rule"}).json()
    assert "id" in rule, rule
    seen.append(pv())
    # list deletion
    assert admin.delete(f"/api/v1/allowlist/{rule['id']}").status_code in (200, 204)
    seen.append(pv())
    # settings change
    s = admin.get("/api/v1/settings").json()
    s["heuristic_thresholds"]["suspicious"] = 31
    assert admin.put("/api/v1/settings", json=s).status_code == 200
    seen.append(pv())
    # model activation
    _fixture_model("review-model")
    assert admin.post("/api/v1/models/scan").status_code == 200
    assert admin.post("/api/v1/models/review-model/activate", json={"enforcement": "warn_only", "confirm": True}).status_code == 200
    seen.append(pv())
    # back to heuristics
    assert admin.post("/api/v1/models/deactivate").status_code == 200
    seen.append(pv())
    assert len(set(seen)) == len(seen), seen


def test_model_activation_invalidates_cached_verdicts(client, device, admin):
    first = check(client, device, URL).json()
    assert first["detection"]["mode"] == "heuristic"
    assert check(client, device, URL).json()["cache"]["hit"] is True
    _fixture_model("review-model")
    admin.post("/api/v1/models/scan")
    assert admin.post("/api/v1/models/review-model/activate", json={"enforcement": "warn_only", "confirm": True}).status_code == 200
    after = check(client, device, URL).json()
    assert after["cache"]["hit"] is False
    assert after["detection"]["mode"] == "trained_model"
    admin.post("/api/v1/models/deactivate")
    back = check(client, device, URL).json()
    assert back["cache"]["hit"] is False and back["detection"]["mode"] == "heuristic"


def test_block_enforced_in_the_browser_is_recorded(client, device, admin):
    """The extension now reports a navigation stopped by a browser block rule with
    the trigger ``blocking_rule``; the console must list it as a block."""
    admin.post("/api/v1/blocklist", json={"match_type": "host_and_subdomains", "value": "blocked.example.net", "reason": "incident"})
    r = check(client, device, "https://www.blocked.example.net/login", trigger="blocking_rule")
    assert r.status_code == 200, r.text
    assert r.json()["action"] == "block"
    items = admin.get("/api/v1/verdicts", params={"action": "block"}).json()["items"]
    assert items and items[0]["trigger"] == "blocking_rule"
    assert items[0]["decision_source"] == "admin_blocklist"
    assert items[0]["hostname"] == "www.blocked.example.net"


def test_repeated_blocked_attempts_are_each_recorded(client, device, admin):
    """Server-side caching must not hide repeated attempts from the console."""
    admin.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "shop.example.net", "reason": "incident"})
    for _ in range(3):
        assert check(client, device, URL).json()["action"] == "block"
    items = admin.get("/api/v1/verdicts", params={"action": "block"}).json()["items"]
    assert len(items) == 3
    assert [i["cached"] for i in items].count(True) == 2


def test_expired_rule_rows_are_not_matched(client, device, admin, db):
    """An expired rule that is still in the table (not yet purged) never applies."""
    admin.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "shop.example.net", "reason": "incident",
                                          "expires_at": _soon(3600)})
    row = db.query(ListEntry).filter(ListEntry.value == "shop.example.net").one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()
    from app.services.policy import list_cache
    list_cache.invalidate()
    assert check(client, device, URL).json()["action"] == "allow"
