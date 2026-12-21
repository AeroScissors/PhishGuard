from __future__ import annotations

import csv
import io

BAD = "http://paypa1-secure-login.test/verify"
GOOD = "https://www.example.com/"


def check(client, device, url, browser_mode=None):
    body = {"url": url, "trigger": "click"}
    if browser_mode:
        body["browser_mode"] = browser_mode
    return client.post("/api/v1/check", json=body, headers=device["headers"])


def test_default_is_alert_only_and_admin_can_require_the_warning_page(client, device, admin):
    assert admin.get("/api/v1/settings").json()["browser_mode"] == "alert_only"
    assert client.get("/api/v1/extension/config", headers=device["headers"]).json()["browser_mode"] == "alert_only"
    s = admin.get("/api/v1/settings").json()
    s["browser_mode"] = "enforce"
    assert admin.put("/api/v1/settings", json=s).status_code == 200
    assert client.get("/api/v1/extension/config", headers=device["headers"]).json()["browser_mode"] == "enforce"
    s["browser_mode"] = "sometimes"
    assert admin.put("/api/v1/settings", json=s).status_code == 422


def test_check_records_what_the_browser_did(client, device, admin):
    assert check(client, device, BAD, "alert_only").status_code == 200
    assert check(client, device, BAD, "enforce").status_code == 200
    assert check(client, device, BAD).status_code == 200  # an older extension sends nothing
    assert check(client, device, BAD, "whatever").status_code == 422
    modes = sorted((v["browser_mode"] or "") for v in admin.get("/api/v1/verdicts").json()["items"])
    assert modes == ["", "alert_only", "enforce"]
    one = admin.get("/api/v1/verdicts", params={"page_size": 1}).json()["items"][0]
    assert admin.get(f"/api/v1/verdicts/{one['id']}").json()["browser_mode"] == one["browser_mode"]


def test_console_check_has_no_browser_mode(admin):
    assert admin.post("/api/v1/check-url", json={"url": BAD}).status_code == 200
    assert admin.get("/api/v1/verdicts").json()["items"][0]["browser_mode"] is None


def test_alert_only_counts_in_analytics_reports_and_csv(client, device, admin):
    check(client, device, BAD, "alert_only")  # flagged, page opened
    check(client, device, BAD, "enforce")  # flagged, warning page shown
    check(client, device, BAD)  # unknown
    check(client, device, GOOD, "alert_only")  # allowed: not counted
    totals = admin.get("/api/v1/analytics").json()["totals"]
    assert totals["alert_only"] == 1 and totals["blocked"] == 3  # blocked stays the server verdict count
    summary = admin.get("/api/v1/reports/summary").json()
    assert summary["alert_only_flagged"] == 1
    assert any("alert-only" in n for n in summary["notes"])
    rows = list(csv.reader(io.StringIO(admin.get("/api/v1/reports/verdicts.csv").text)))
    assert rows[0][-1] == "browser_mode" and rows[0][-2] == "user_proceeded"
    assert sorted(r[-1] for r in rows[1:]) == ["", "alert_only", "alert_only", "enforce"]
