from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from phishguard_detection.providers.artifacts import sha256_file

from app.config import get_settings
from app.models import ThreatFeed
from app.services.model_registry import NOT_TRAINED_STATUS
from app.services.threat_intel import sync_feed


def _fixture_model(model_id: str, **manifest_overrides) -> Path:
    """Writes a DummyClassifier artifact. It is a test fixture that exercises
    loading, activation and rollback only; it is not a phishing model."""
    from sklearn.dummy import DummyClassifier
    from skops.io import dump

    d = Path(get_settings().models_dir) / model_id
    d.mkdir(parents=True, exist_ok=True)
    clf = DummyClassifier(strategy="prior").fit([[0.0] * len(FEATURE_NAMES), [1.0] * len(FEATURE_NAMES)], [0, 1])
    dump(clf, d / "model.skops")
    manifest = {
        "format_version": 1, "model_id": model_id, "model_version": "0.0.1",
        "algorithm": "DummyClassifier (test fixture, not a phishing model)", "artifact_file": "model.skops",
        "artifact_sha256": sha256_file(d / "model.skops"), "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES), "training_date": "2026-12-13",
        "dataset_provenance": "Synthetic constant labels generated inside the test suite.",
        "metrics": {"precision": 0.5, "recall": 0.5, "f1": 0.5, "false_positive_rate": 0.5},
        "evaluation_methodology": "Test fixture only. Placeholder numbers that exercise the validation code.",
    }
    manifest.update(manifest_overrides)
    (d / "manifest.json").write_text(json.dumps(manifest))
    return d


@pytest.fixture(autouse=True)
def _clean_models():
    import shutil

    root = Path(get_settings().models_dir)
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)
    yield


def test_starts_without_model(admin):
    body = admin.get("/api/v1/models").json()
    assert body["items"] == []
    assert body["status"]["status_text"] == NOT_TRAINED_STATUS
    assert body["empty_state"]


def test_register_activate_and_rollback(client, device, admin):
    _fixture_model("fixture-a")
    _fixture_model("fixture-b")
    scan = admin.post("/api/v1/models/scan").json()["results"]
    assert all(r["ok"] for r in scan), scan
    assert admin.post("/api/v1/models/fixture-a/activate", json={"confirm": False}).status_code == 400
    r = admin.post("/api/v1/models/fixture-a/activate", json={"enforcement": "warn_only", "confirm": True, "reason": "test"})
    assert r.status_code == 200, r.text
    assert r.json()["status"]["detection_mode"] == "trained_model"
    body = client.post("/api/v1/check", json={"url": "https://www.example.com/"}, headers=device["headers"]).json()
    assert body["detection"]["mode"] == "trained_model"
    assert body["detection"]["score_type"] == "model_probability"
    assert admin.post("/api/v1/models/fixture-b/activate", json={"enforcement": "warn_only", "confirm": True}).status_code == 200
    rb = admin.post("/api/v1/models/fixture-b/rollback").json()
    assert rb["rolled_back_to"] == "fixture-a"
    rb = admin.post("/api/v1/models/fixture-a/rollback").json()
    assert rb["rolled_back_to"] is None and rb["status"]["status_text"] == NOT_TRAINED_STATUS
    body = client.post("/api/v1/check", json={"url": "https://www.example.com/x"}, headers=device["headers"]).json()
    assert body["detection"]["mode"] == "heuristic"


def test_incompatible_or_unmetered_models_refused(admin):
    _fixture_model("old-schema", feature_schema_version="0.9.0")
    _fixture_model("no-metrics", metrics={"precision": 2.0})
    admin.post("/api/v1/models/scan")
    items = {m["model_id"] if "model_id" in m else m["id"]: m for m in admin.get("/api/v1/models").json()["items"]}
    for mid in ("old-schema", "no-metrics"):
        if mid in items:
            assert items[mid]["can_activate"] is False
        r = admin.post(f"/api/v1/models/{mid}/activate", json={"enforcement": "warn_only", "confirm": True})
        assert r.status_code in (404, 422), (mid, r.text)


def test_tampered_active_model_falls_back_to_heuristics(client, device, admin):
    d = _fixture_model("fixture-a")
    admin.post("/api/v1/models/scan")
    admin.post("/api/v1/models/fixture-a/activate", json={"enforcement": "warn_only", "confirm": True})
    with open(d / "model.skops", "ab") as fh:
        fh.write(b"tamper")
    from app.services.model_registry import provider_manager

    provider_manager._gen = -1  # simulate a restart / reload
    status = admin.get("/api/v1/models/status").json()
    assert status["detection_mode"] == "heuristic"
    assert "failed to load" in status["status_text"]
    body = client.post("/api/v1/check", json={"url": "https://www.example.com/"}, headers=device["headers"]).json()
    assert body["detection"]["mode"] == "heuristic"


def test_model_id_traversal_rejected(admin):
    r = admin.post("/api/v1/models/..%2F..%2Fetc/activate", json={"enforcement": "warn_only", "confirm": True})
    assert r.status_code in (404, 422)


def test_mock_provider_never_in_production(monkeypatch):
    from app.config import Settings

    with pytest.raises(ValueError):
        Settings(env="production", secret_key="x" * 40, allow_mock_provider=True)
    with pytest.raises(ValueError):
        Settings(env="production", secret_key="changeme")


def test_mock_override_requires_test_env(monkeypatch):
    from phishguard_detection.providers.mock import MockDetectionProvider

    from app.services.model_registry import provider_manager

    monkeypatch.setattr(get_settings(), "allow_mock_provider", False)
    with pytest.raises(RuntimeError):
        provider_manager.set_test_override(MockDetectionProvider(allow=True))


def test_mock_mode_is_labelled(client, device):
    from phishguard_detection.providers.mock import MockDetectionProvider

    from app.services.model_registry import provider_manager

    provider_manager.set_test_override(MockDetectionProvider(allow=True))
    body = client.post("/api/v1/check", json={"url": "https://mock-high.example.com/"}, headers=device["headers"]).json()
    assert body["detection"]["mode"] == "test_mock" and body["risk_level"] == "high"


def test_retraining_dataset_export(admin, client, device):
    vid = client.post("/api/v1/check", json={"url": "http://paypa1-secure-login.test/verify"}, headers=device["headers"]).json()["verdict_id"]
    fid = client.post("/api/v1/feedback", json={"verdict_id": vid, "kind": "false_positive"}, headers=device["headers"]).json()["feedback_id"]
    listing = admin.get("/api/v1/retraining").json()
    assert listing["training_configured"] is True and "phishguard retrain" in listing["retrain_command"]
    assert listing["eligible"]["pending_feedback_excluded"] == 1
    job = admin.post("/api/v1/retraining", json={}).json()
    assert job["status"] == "no_data" and job["dataset_rows"] == 0
    admin.post(f"/api/v1/feedback/{fid}/review", json={"decision": "approved"})
    job = admin.post("/api/v1/retraining", json={}).json()
    assert job["dataset_rows"] == 1 and job["dataset_available"]
    csv_text = admin.get(f"/api/v1/retraining/{job['id']}/dataset").text
    header = csv_text.splitlines()[0].split(",")
    assert header[:3] == ["sample_id", "source", "label"] and header[3:] == list(FEATURE_NAMES)


# ------------------------------------------------------------- feeds --

def test_feed_failure_is_recorded(db):
    feed = db.get(ThreatFeed, "openphish") or ThreatFeed(id="openphish", provider="openphish", name="OpenPhish")
    from app.services.threat_intel import ensure_default_feeds

    ensure_default_feeds(db)
    db.commit()
    feed = db.get(ThreatFeed, "openphish")
    feed.enabled = True
    db.commit()

    def boom(request):
        return httpx.Response(503, text="unavailable")

    result = sync_feed(db, feed, transport=httpx.MockTransport(boom))
    assert result["ok"] is False
    db.refresh(feed)
    assert feed.last_error and feed.last_success_at is None


def test_feed_parsing_with_mock_transport(db):
    from app.services.threat_intel import ensure_default_feeds

    ensure_default_feeds(db)
    db.commit()
    feed = db.get(ThreatFeed, "openphish")
    feed.enabled = True
    db.commit()
    body = "https://a.phishguard-fixture.test/x\nhttps://b.phishguard-fixture.test/y\nhttps://a.phishguard-fixture.test/x\n"
    result = sync_feed(db, feed, transport=httpx.MockTransport(lambda r: httpx.Response(200, text=body)))
    assert result == {"ok": True, "entries": 2, "added": 2, "deactivated": 0, "duplicates": 1, "invalid": 0}
    result = sync_feed(db, feed, transport=httpx.MockTransport(lambda r: httpx.Response(200, text="https://a.phishguard-fixture.test/x\n")))
    assert result["deactivated"] == 1


def test_feed_size_cap(db, monkeypatch):
    from app.services.threat_intel import ensure_default_feeds

    ensure_default_feeds(db)
    db.commit()
    feed = db.get(ThreatFeed, "openphish")
    monkeypatch.setattr(get_settings(), "feed_max_bytes", 100)
    result = sync_feed(db, feed, transport=httpx.MockTransport(lambda r: httpx.Response(200, text="https://x.test/\n" * 100)))
    assert result["ok"] is False


def test_custom_feed_requires_https(admin):
    r = admin.post("/api/v1/threat-feeds", json={"id": "custom", "name": "C", "url": "http://feeds.example.com/list.txt"})
    assert r.status_code == 422
    r = admin.post("/api/v1/threat-feeds", json={"id": "custom", "name": "C", "url": "https://feeds.example.com/list.txt"})
    assert r.status_code == 200


def test_feed_fetch_ssrf_guards():
    from phishguard_ti.providers import FeedFetchError, URLListProvider

    p = URLListProvider()
    for bad in ("http://feeds.example.com/x", "file:///etc/passwd", "gopher://127.0.0.1/"):
        with pytest.raises(FeedFetchError):
            p.fetch(bad, max_bytes=1000)


def test_offline_feed_freshness(admin):
    feeds = {f["id"]: f for f in admin.get("/api/v1/threat-feeds").json()["items"]}
    assert feeds["openphish"]["freshness"] == "disabled"
    assert feeds["local-fixture"]["attribution"]
    assert admin.post("/api/v1/threat-feeds/openphish/refresh").status_code == 409


def test_redis_outage_degrades_gracefully(client, device, monkeypatch):
    from app.redis_client import get_redis

    r = get_redis()
    monkeypatch.setattr(r, "_client", __import__("redis").Redis.from_url("redis://127.0.0.1:1/0", socket_timeout=0.1,
                                                                           socket_connect_timeout=0.1, decode_responses=True))
    r._down_until = 0
    body = client.post("/api/v1/check", json={"url": "https://www.example.com/"}, headers=device["headers"])
    assert body.status_code == 200
    ready = client.get("/api/v1/ready").json()
    assert ready["redis"] is False and ready["status"] == "degraded"


def test_feed_fetch_rejects_private_targets():
    from phishguard_ti.providers import FeedFetchError, check_public_https

    for bad in ("https://127.0.0.1/feed", "https://10.0.0.5/feed", "https://169.254.169.254/latest/meta-data",
                "https://[::1]/feed", "https://localhost/feed"):
        with pytest.raises(FeedFetchError):
            check_public_https(bad)


def test_feed_redirect_to_http_refused():
    from phishguard_ti.providers import FeedFetchError, URLListProvider

    def handler(request):
        if request.url.scheme == "https":
            return httpx.Response(302, headers={"Location": "http://feeds.example.com/plain"})
        return httpx.Response(200, text="https://x.test/\\n")

    with pytest.raises(FeedFetchError):
        URLListProvider().fetch("https://feeds.example.com/list", max_bytes=1000, transport=httpx.MockTransport(handler))
