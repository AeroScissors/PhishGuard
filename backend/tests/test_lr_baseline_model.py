"""The shipped lr-baseline-v1 model, bundled-model installation and the
built-in retraining command, all through the real backend.

lr-baseline-v1 is the logistic regression the project owner trained outside
PhishGuard and committed under models/. These tests check how PhishGuard
handles that artifact (integrity, schema, loading, explanations, activation,
caching, rollback). They do not judge its accuracy; scripts/evaluate_model.py
and docs/TEST_REPORT.md cover that.

Retraining tests fit tiny models on synthetic rows from reserved test domains.
They exercise the command; the resulting models are discarded.
"""

from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path

import pytest

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features
from phishguard_detection.schema import is_compatible

from app.config import get_settings
from app.db import SessionLocal
from app.models import ModelVersion, RetrainingJob, ThreatFeed, ThreatIndicator
from app.services.bundled_models import install_bundled_models
from app.services.model_registry import NOT_TRAINED_STATUS
from app.services.retraining import run_retraining

REPO_MODELS = Path(__file__).resolve().parents[2] / "models"
BASELINE = "lr-baseline-v1"
BASELINE_SHA = "86050738f053e5a83855e6a96183b715789205603ca9e8a01abedae4dc094d0b"


@pytest.fixture(autouse=True)
def _models(monkeypatch):
    root = Path(get_settings().models_dir)
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(get_settings(), "bundled_models_dir", None)
    yield root


def _install_baseline(root: Path) -> Path:
    target = root / BASELINE
    shutil.copytree(REPO_MODELS / BASELINE, target)
    return target


def _check(client, device, url: str) -> dict:
    r = client.post("/api/v1/check", json={"url": url}, headers=device["headers"])
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------- the artifact --

def test_shipped_artifact_matches_manifest_and_schema():
    manifest = json.loads((REPO_MODELS / BASELINE / "manifest.json").read_text())
    from phishguard_detection.providers.artifacts import sha256_file

    assert sha256_file(REPO_MODELS / BASELINE / "model.skops") == manifest["artifact_sha256"] == BASELINE_SHA
    # Trained on schema 1.0.0 (35 features). The server is on 1.1.0, which only
    # appends features, so this model keeps working on the first 35 values.
    assert manifest["feature_schema_version"] == "1.0.0"
    assert manifest["feature_names"] == list(FEATURE_NAMES[:35])
    assert is_compatible(manifest["feature_schema_version"], manifest["feature_names"])[0]
    assert manifest["algorithm"] == "sklearn.linear_model._logistic.LogisticRegression"


def test_shipped_artifact_loads_with_trusted_types_only():
    from skops.io import get_untrusted_types

    from phishguard_detection.providers.artifacts import load_skops_model, read_manifest

    path = REPO_MODELS / BASELINE / "model.skops"
    assert get_untrusted_types(file=str(path)) == []
    model = load_skops_model(REPO_MODELS / BASELINE, read_manifest(REPO_MODELS / BASELINE))
    assert type(model).__name__ == "LogisticRegression"
    assert int(model.n_features_in_) == 35 and list(model.classes_) == [0, 1]


def test_register_through_api(admin, _models):
    _install_baseline(_models)
    results = admin.post("/api/v1/models/scan").json()["results"]
    assert results == [{"model_id": BASELINE, "ok": True, "messages": [
        "schema: compatible (feature schema 1.0.0: the model reads the first 35 of 63 features)", "metrics: ok", "integrity: SHA-256 matches", "load: model loaded with trusted types only"]}]
    item = next(m for m in admin.get("/api/v1/models").json()["items"] if m["id"] == BASELINE)
    assert item["status"] == "registered" and item["can_activate"] and item["artifact_sha256"] == BASELINE_SHA
    assert item["metrics"]["false_positive_rate"] == pytest.approx(0.003302)
    # Registration alone never changes detection.
    assert admin.get("/api/v1/models/status").json()["status_text"] == NOT_TRAINED_STATUS


# --------------------------------------- activation, inference, rollback --

def test_activation_inference_explanations_and_rollback(client, device, admin, _models):
    _install_baseline(_models)
    admin.post("/api/v1/models/scan")
    url = "http://paypa1-account-verify.test/login/confirm?session=1"
    before = _check(client, device, url)
    assert before["detection"]["mode"] == "heuristic"
    assert _check(client, device, url)["cache"]["hit"] is True

    r = admin.post(f"/api/v1/models/{BASELINE}/activate", json={"enforcement": "warn_only", "confirm": True, "reason": "integration test"})
    assert r.status_code == 200, r.text
    assert r.json()["status"]["status_text"] == "Trained model active: lr-baseline-v1@1.0.0 (warnings only: never blocks)"

    # Activation must not serve the cached heuristic verdict.
    after = _check(client, device, url)
    assert after["cache"]["hit"] is False
    det = after["detection"]
    assert det["mode"] == "trained_model" and det["provider_version"] == "lr-baseline-v1@1.0.0"
    assert det["score_type"] == "model_probability" and det["explanation_method"] == "linear_contribution"

    # linear_contribution = coefficient x feature value, recomputed independently here.
    from phishguard_detection.providers.artifacts import load_skops_model, read_manifest

    model = load_skops_model(_models / BASELINE, read_manifest(_models / BASELINE))
    features = extract_features(url)
    expected = {n: float(c) * v for n, c, v in zip(FEATURE_NAMES[:35], model.coef_[0], features.vector[:35], strict=True)}
    assert det["explanations"], "a model verdict must explain itself"
    for e in det["explanations"]:
        assert e["contribution"] == pytest.approx(round(expected[e["feature"]], 6))
        assert e["value"] == features.values[e["feature"]]
    top = sorted((abs(v) for v in expected.values() if v), reverse=True)[: len(det["explanations"])]
    assert [abs(e["contribution"]) for e in det["explanations"]] == pytest.approx([round(t, 6) for t in top])
    proba = float(model.predict_proba([features.vector[:35]])[0][1])
    assert det["risk_score"] == pytest.approx(round(proba * 100, 2))
    assert det["prediction"] == ("phishing" if proba >= 0.5 else "benign")
    # Console thresholds for a model: suspicious >= 50, high >= 80.
    expected_level = "high" if det["risk_score"] >= 80 else "suspicious" if det["risk_score"] >= 50 else "low"
    assert after["risk_level"] == expected_level

    # The admin console shows the model verdict with the model version.
    vid = after["verdict_id"]
    v = admin.get(f"/api/v1/verdicts/{vid}").json()
    assert v["detection_mode"] == "trained_model" and v["risk_level"] == expected_level
    assert json.dumps(v).count("lr-baseline-v1@1.0.0") >= 1

    rb = admin.post(f"/api/v1/models/{BASELINE}/rollback").json()
    assert rb["rolled_back_to"] is None and rb["status"]["status_text"] == NOT_TRAINED_STATUS
    again = _check(client, device, url)
    assert again["cache"]["hit"] is False and again["detection"]["mode"] == "heuristic"


def test_model_warning_and_block_actions(client, device, admin, _models):
    """The browser receives the model's risk level and the configured action."""
    _install_baseline(_models)
    admin.post("/api/v1/models/scan")
    admin.post(f"/api/v1/models/{BASELINE}/activate", json={"enforcement": "warn_only", "confirm": True})
    url = "http://secure-paypa1-login.test/account/verify/update.php?id=1"
    capped = _check(client, device, url)
    assert capped["risk_level"] == "high" and capped["action"] == "warn" and capped["enforcement"]["action_capped"] is True
    r = admin.post("/api/v1/models/enforcement", json={"mode": "enforce", "confirm": True})
    assert r.status_code == 200, r.text
    high = _check(client, device, url)
    assert high["risk_level"] == "high" and high["action"] == "block"
    assert high["reasons"], "the warning page needs reasons"
    low = _check(client, device, "https://www.example.com")
    assert low["detection"]["mode"] == "trained_model"
    assert low["risk_level"] == "low" and low["action"] == "allow"


def test_allowlist_still_overrides_model(client, device, admin, _models):
    _install_baseline(_models)
    admin.post("/api/v1/models/scan")
    admin.post(f"/api/v1/models/{BASELINE}/activate", json={"enforcement": "warn_only", "confirm": True})
    url = "https://docs.example.org/guide/getting-started"
    assert _check(client, device, url)["action"] != "allow"
    r = admin.post("/api/v1/allowlist", json={"match_type": "host_and_subdomains", "value": "example.org", "reason": "integration test"})
    assert r.status_code in (200, 201), r.text
    body = _check(client, device, url)
    assert body["decision_source"] == "admin_allowlist" and body["action"] == "allow"


def test_tampered_shipped_artifact_refused(admin, _models):
    d = _install_baseline(_models)
    with open(d / "model.skops", "ab") as fh:
        fh.write(b"x")
    result = admin.post("/api/v1/models/scan").json()["results"][0]
    assert result["ok"] is False and "integrity: SHA-256 mismatch" in result["messages"]
    r = admin.post(f"/api/v1/models/{BASELINE}/activate", json={"enforcement": "warn_only", "confirm": True})
    assert r.status_code == 422


def test_pickle_renamed_as_skops_refused(admin, _models):
    import pickle

    d = _install_baseline(_models)
    (d / "model.skops").write_bytes(pickle.dumps({"not": "a model"}))
    manifest = json.loads((d / "manifest.json").read_text())
    from phishguard_detection.providers.artifacts import sha256_file

    manifest["artifact_sha256"] = sha256_file(d / "model.skops")
    (d / "manifest.json").write_text(json.dumps(manifest))
    result = admin.post("/api/v1/models/scan").json()["results"][0]
    assert result["ok"] is False and any(m.startswith("load:") for m in result["messages"])


# ------------------------------------------------------- bundled models --

def test_bundled_models_install_and_register_without_activating(admin, _models, monkeypatch):
    monkeypatch.setattr(get_settings(), "bundled_models_dir", REPO_MODELS)
    with SessionLocal() as db:
        first = install_bundled_models(db)
        db.commit()
    assert [(r["model_id"], r["ok"], r["action"]) for r in first] == [
        (BASELINE, True, "installed"), ("xgb-multisource-v1", True, "installed")]
    assert (_models / BASELINE / "model.skops").is_file()
    with SessionLocal() as db:
        second = install_bundled_models(db)
        db.commit()
        row = db.get(ModelVersion, BASELINE)
        assert row.status == "registered"
    assert second[0]["action"] == "already_installed"
    assert admin.get("/api/v1/models/status").json()["status_text"] == NOT_TRAINED_STATUS


def test_bundled_install_keeps_existing_different_model(_models, monkeypatch):
    monkeypatch.setattr(get_settings(), "bundled_models_dir", REPO_MODELS)
    d = _install_baseline(_models)
    manifest = json.loads((d / "manifest.json").read_text())
    manifest["artifact_sha256"] = "0" * 64
    (d / "manifest.json").write_text(json.dumps(manifest))
    with SessionLocal() as db:
        result = install_bundled_models(db)[0]
    assert result["ok"] is False and "left unchanged" in result["messages"][0]
    assert json.loads((d / "manifest.json").read_text())["artifact_sha256"] == "0" * 64


def test_tampered_bundled_model_not_installed(_models, monkeypatch, tmp_path):
    src = tmp_path / "bundled"
    shutil.copytree(REPO_MODELS / BASELINE, src / BASELINE)
    with open(src / BASELINE / "model.skops", "ab") as fh:
        fh.write(b"x")
    monkeypatch.setattr(get_settings(), "bundled_models_dir", src)
    with SessionLocal() as db:
        result = install_bundled_models(db)[0]
        assert db.get(ModelVersion, BASELINE) is None
    assert result["ok"] is False and not (_models / BASELINE).exists()


def test_startup_installs_bundled_model(_models, monkeypatch):
    monkeypatch.setattr(get_settings(), "bundled_models_dir", REPO_MODELS)
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app, base_url="https://testserver"):
        pass
    with SessionLocal() as db:
        assert db.get(ModelVersion, BASELINE).status == "registered"


# ---------------------------------------------------------- retraining --

PHISH_URLS = [f"http://secure-login-{i}.paypa1-verify{i}.test/account/verify/update.php?id={i}" for i in range(60)]
BENIGN_URLS = [f"https://www.benign-site{i}.example/" for i in range(60)]


def _base_dataset(path: Path, phish: list[str], benign: list[str]) -> Path:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["label", "registrable_domain", *FEATURE_NAMES])
        for label, urls in ((1, phish), (0, benign)):
            for u in urls:
                fs = extract_features(u)
                w.writerow([label, fs.metadata["registrable_domain"], *fs.vector])
    return path


def _approved_feedback(client, device, admin, url: str, kind: str) -> None:
    vid = _check(client, device, url)["verdict_id"]
    fid = client.post("/api/v1/feedback", json={"verdict_id": vid, "kind": kind}, headers=device["headers"]).json()["feedback_id"]
    assert admin.post(f"/api/v1/feedback/{fid}/review", json={"decision": "approved"}).status_code == 200


def test_retrain_from_feedback_feed_and_base_dataset(client, device, admin, _models, tmp_path):
    _approved_feedback(client, device, admin, "https://shop.example.net/checkout/login", "false_positive")
    _approved_feedback(client, device, admin, "http://account-review.example.org/", "false_negative")
    with SessionLocal() as db:
        feed = ThreatFeed(id="test-public-feed", name="Public feed (test)", provider="openphish", url="https://feed.example.com/feed.txt",
                          enabled=True, is_fixture=False)
        db.add(feed)
        db.flush()
        for i in range(5):
            u = f"http://wallet-unlock{i}.example.test/kyc/verify"
            db.add(ThreatIndicator(feed_id=feed.id, url_fingerprint=f"fp-{i}", hostname=f"wallet-unlock{i}.example.test",
                                   url_sanitized=u, active=True, features=extract_features(u).values,
                                   feature_schema_version=FEATURE_SCHEMA_VERSION))
        db.commit()
    base = _base_dataset(tmp_path / "base.csv", PHISH_URLS, BENIGN_URLS)
    with SessionLocal() as db:
        job = run_retraining(db, base_dataset=base, include_feeds=True, model_id="lr-retrained-test", min_per_class=20)
        db.commit()
        job_id, status, counts, result = job.id, job.status, job.label_counts, job.params.get("result")
    assert status == "trained_registered", counts
    assert counts["by_source"]["reviewed_feedback"] == {"benign_0": 1, "phishing_1": 1}
    assert counts["by_source"]["threat_feed_original_features"] == {"benign_0": 0, "phishing_1": 5}
    assert counts["by_source"]["base_dataset"] == {"benign_0": 60, "phishing_1": 60}
    assert result["shared_domains"] == 0 and result["test_rows"] > 0
    manifest = json.loads((_models / "lr-retrained-test" / "manifest.json").read_text())
    for k in ("precision", "recall", "f1", "false_positive_rate"):
        assert manifest["metrics"][k] == result[k] and 0 <= result[k] <= 1
    assert f"job {job_id}" in manifest["dataset_provenance"]

    item = next(m for m in admin.get("/api/v1/models").json()["items"] if m["id"] == "lr-retrained-test")
    assert item["status"] == "registered" and item["can_activate"]
    assert admin.get("/api/v1/models/status").json()["status_text"] == NOT_TRAINED_STATUS
    jobs = admin.get("/api/v1/retraining").json()["items"]
    assert jobs[0]["status"] == "trained_registered"

    # The retrained model can be activated and explains itself like the baseline.
    assert admin.post("/api/v1/models/lr-retrained-test/activate", json={"enforcement": "warn_only", "confirm": True}).status_code == 200
    det = _check(client, device, "http://secure-login-99.paypa1-verify3.test/account/verify/update.php?id=9")["detection"]
    assert det["provider_version"] == "lr-retrained-test@1.0.0" and det["explanation_method"] == "linear_contribution"


def test_retrain_refuses_too_little_data(client, device, admin, _models):
    _approved_feedback(client, device, admin, "https://shop.example.net/checkout/login", "false_positive")
    with SessionLocal() as db:
        job = run_retraining(db, model_id="lr-too-small")
        db.commit()
        assert job.status == "insufficient_data" and "not enough labelled data" in job.message
    assert not (_models / "lr-too-small").exists()


def test_retrain_never_overwrites_a_model(_models, tmp_path):
    _install_baseline(_models)
    base = _base_dataset(tmp_path / "base.csv", PHISH_URLS, BENIGN_URLS)
    with SessionLocal() as db:
        job = run_retraining(db, base_dataset=base, model_id=BASELINE, min_per_class=20)
        db.commit()
        assert job.status == "failed" and "already exists" in job.message
    from phishguard_detection.providers.artifacts import sha256_file

    assert sha256_file(_models / BASELINE / "model.skops") == BASELINE_SHA


def test_retrain_rejects_bad_base_dataset(_models, tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("label,url\n1,http://x.test/\n")
    with SessionLocal() as db:
        job = run_retraining(db, base_dataset=bad, model_id="lr-bad")
        assert job.status == "failed" and "missing columns" in job.message


def test_retrain_accepts_true_false_text_and_skips_non_numeric(_models, tmp_path):
    """pandas writes bool columns as True/False; those count as 1/0, other text is skipped."""
    path = tmp_path / "bools.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["label", "registrable_domain", *FEATURE_NAMES])
        for label, urls in ((1, PHISH_URLS), (0, BENIGN_URLS)):
            for u in urls:
                fs = extract_features(u)
                w.writerow([label, fs.metadata["registrable_domain"], *(fs.values[n] for n in FEATURE_NAMES)])
        w.writerow([1, "bad.test", *(["not-a-number"] * len(FEATURE_NAMES))])
    with SessionLocal() as db:
        job = run_retraining(db, base_dataset=path, model_id="lr-bools", min_per_class=20)
        db.commit()
        assert job.status == "trained_registered", job.label_counts
        assert job.label_counts["by_source"]["base_dataset"] == {"benign_0": 60, "phishing_1": 60}
        assert job.label_counts["skipped"] == {"base_bad_values": 1}


def test_retrain_ignores_unreviewed_and_fixture_data(client, device, admin, _models, tmp_path):
    vid = _check(client, device, "https://pending.example.net/a")["verdict_id"]
    client.post("/api/v1/feedback", json={"verdict_id": vid, "kind": "false_positive"}, headers=device["headers"])
    with SessionLocal() as db:
        feed = ThreatFeed(id="fixture-feed", name="Fixture", provider="openphish", url="https://feed.example.com/f.txt",
                          enabled=True, is_fixture=True)
        db.add(feed)
        db.flush()
        db.add(ThreatIndicator(feed_id=feed.id, url_fingerprint="fx", hostname="fx.example.test",
                               url_sanitized="http://fx.example.test/", active=True))
        db.commit()
    base = _base_dataset(tmp_path / "base.csv", PHISH_URLS, BENIGN_URLS)
    with SessionLocal() as db:
        job = run_retraining(db, base_dataset=base, include_feeds=True, model_id="lr-clean", min_per_class=20)
        db.commit()
        assert set(job.label_counts["by_source"]) == {"base_dataset"}


def test_retrain_cli(client, device, admin, _models, tmp_path, capsys):
    from app.cli import main

    base = _base_dataset(tmp_path / "base.csv", PHISH_URLS, BENIGN_URLS)
    code = main(["retrain", "--base-dataset", str(base), "--model-id", "lr-cli-test", "--min-per-class", "20"])
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["status"] == "trained_registered"
    with SessionLocal() as db:
        assert db.get(RetrainingJob, out["job"]).status == "trained_registered"
        assert db.get(ModelVersion, "lr-cli-test").status == "registered"
