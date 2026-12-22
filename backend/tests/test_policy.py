from __future__ import annotations

from app.models import ThreatFeed
from app.services.threat_intel import sync_feed


def check(client, device, url):
    return client.post("/api/v1/check", json={"url": url}, headers=device["headers"]).json()


def test_allowlist_overrides_heuristics(client, device, admin):
    url = "http://paypa1-secure-login.test/verify"
    assert check(client, device, url)["action"] == "block"
    admin.post("/api/v1/allowlist", json={"match_type": "exact_host", "value": "paypa1-secure-login.test", "reason": "approved vendor"})
    body = check(client, device, url)
    assert body["action"] == "allow" and body["decision_source"] == "admin_allowlist"
    # heuristic findings are still reported
    assert body["detection"]["risk_score"] > 0


def test_block_beats_allow_and_conflict_reported(client, device, admin):
    admin.post("/api/v1/allowlist", json={"match_type": "host_and_subdomains", "value": "example.org", "reason": "corp"})
    r = admin.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "files.example.org", "reason": "compromised"})
    assert r.json()["conflicts"], r.json()
    body = check(client, device, "https://files.example.org/a")
    assert body["action"] == "block" and body["decision_source"] == "admin_blocklist"
    assert body["policy"]["conflicts"]
    assert check(client, device, "https://www.example.org/")["action"] == "allow"
    pol = admin.get("/api/v1/policies").json()
    assert pol["conflicts"][0]["resolution"] == "block rule wins"


def test_exact_url_rules(client, device, admin):
    admin.post("/api/v1/blocklist", json={"match_type": "exact_url", "value": "https://www.example.com/bad/page", "reason": "phish report"})
    assert check(client, device, "https://www.example.com/bad/page")["action"] == "block"
    assert check(client, device, "https://www.example.com/bad/page#x")["action"] == "block"
    assert check(client, device, "https://www.example.com/good")["action"] == "allow"


def test_duplicate_and_invalid_rules(admin):
    body = {"match_type": "exact_host", "value": "dup.example.com", "reason": "test rule"}
    assert admin.post("/api/v1/blocklist", json=body).status_code == 200
    assert admin.post("/api/v1/blocklist", json=body).status_code == 409
    assert admin.post("/api/v1/blocklist", json={**body, "value": "not a host!"}).status_code == 422
    assert admin.post("/api/v1/blocklist", json={**body, "value": "x.example.com", "expires_at": "2020-01-01T00:00:00Z"}).status_code == 422


def test_rule_deletion_restores_verdict(client, device, admin):
    entry = admin.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "www.example.net", "reason": "test"}).json()
    assert check(client, device, "https://www.example.net/")["action"] == "block"
    assert admin.delete(f"/api/v1/blocklist/{entry['id']}").status_code == 200
    assert check(client, device, "https://www.example.net/")["action"] == "allow"
    assert admin.get("/api/v1/blocklist").json()["items"] == []
    assert len(admin.get("/api/v1/blocklist", params={"include_deleted": True}).json()["items"]) == 1


def _enable_fixture_feed(db):
    feed = db.get(ThreatFeed, "local-fixture")
    feed.enabled = True
    db.commit()
    return feed


def test_threat_intel_fixture_blocks(client, device, admin, db):
    feed = _enable_fixture_feed(db)
    result = sync_feed(db, feed)
    assert result["ok"] and result["entries"] >= 3 and result["duplicates"] >= 1 and result["invalid"] >= 1
    body = check(client, device, "https://login-portal.phishguard-fixture.test/account/verify")
    assert body["action"] == "block", body
    assert body["decision_source"] == "threat_intel"
    assert body["threat_intelligence"]["matched"] is True
    assert "attribution" in body["threat_intelligence"]["matches"][0]


def test_allowlist_overrides_threat_intel_by_default(client, device, admin, db):
    sync_feed(db, _enable_fixture_feed(db))
    url = "https://login-portal.phishguard-fixture.test/account/verify"
    admin.post("/api/v1/allowlist", json={"match_type": "host_and_subdomains", "value": "phishguard-fixture.test", "reason": "mistake"})
    body = check(client, device, url)
    assert body["action"] == "allow" and body["decision_source"] == "admin_allowlist"
    s = admin.get("/api/v1/settings").json()
    assert s["allowlist_overrides_threat_intel"] is True
    s["allowlist_overrides_threat_intel"] = False
    assert admin.put("/api/v1/settings", json=s).status_code == 200
    body = check(client, device, url)
    assert body["action"] == "block" and body["decision_source"] == "threat_intel"
    assert body["policy"]["conflicts"] or body["policy"]["matched_rules"]


def test_blocking_rules_for_extension(client, device, admin, db):
    sync_feed(db, _enable_fixture_feed(db))
    admin.post("/api/v1/blocklist", json={"match_type": "host_and_subdomains", "value": "evil.example.com", "reason": "incident"})
    r = client.get("/api/v1/extension/blocking-rules", headers=device["headers"])
    assert r.status_code == 200
    body = r.json()
    assert body["version"]
    kinds = {(x["kind"], x["source"]) for x in body["rules"]}
    assert ("host", "admin_blocklist") in kinds and ("url", "threat_intel") in kinds
    assert any(x["value"] == "evil.example.com" and x["include_subdomains"] for x in body["rules"])
