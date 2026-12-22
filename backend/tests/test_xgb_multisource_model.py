"""The shipped xgb-multisource-v1 model (round 5): artifact checks, bundled
registration without activation, activation with its suggested thresholds,
TreeSHAP explanations in plain English, overrides, verdict history and rollback."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features

from app.config import get_settings
from app.db import SessionLocal
from app.models import AuditLog, ModelVersion
from app.services.bundled_models import activate_on_first_install, install_bundled_models
from app.services.model_registry import NOT_TRAINED_STATUS

REPO_MODELS = Path(__file__).resolve().parents[2] / "models"
XGB = "xgb-multisource-v1"
XGB_SHA = "c0194a292d2a64e0f953b43ed976be9b79b88f7ba08eb6991545f9496ee133d6"
PHISH = "http://secure-login-verify.account-update.test/wp-admin/signin.php?user=a@b.test"


@pytest.fixture(autouse=True)
def _models(monkeypatch):
    root = Path(get_settings().models_dir)
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(get_settings(), "bundled_models_dir", None)
    yield root


def _install(root: Path, name: str = XGB) -> Path:
    shutil.copytree(REPO_MODELS / name, root / name)
    return root / name


def _check(client, device, url: str) -> dict:
    r = client.post("/api/v1/check", json={"url": url}, headers=device["headers"])
    assert r.status_code == 200, r.text
    return r.json()


def _manifest() -> dict:
    return json.loads((REPO_MODELS / XGB / "manifest.json").read_text())


def test_shipped_artifact_is_checked_xgboost_json_on_schema_1_1():
    from phishguard_detection.providers.artifacts import read_manifest, sha256_file, validate_artifact

    m = _manifest()
    assert sha256_file(REPO_MODELS / XGB / "model.json") == m["artifact_sha256"] == XGB_SHA
    assert m["artifact_format"] == "xgboost_json" and m["algorithm"] == "xgboost.sklearn.XGBClassifier"
    assert m["feature_schema_version"] == FEATURE_SCHEMA_VERSION == "1.1.0"
    assert m["feature_names"] == list(FEATURE_NAMES) and len(FEATURE_NAMES) == 63
    rec = m["recommended_thresholds"]
    assert rec["selected_on"] == "validation" and 0 < rec["suspicious"] < rec["high"] < 1
    assert len(m["verification_samples"]) == 500
    report = validate_artifact(REPO_MODELS / XGB, read_manifest(REPO_MODELS / XGB))
    assert report.ok, report.messages
    metrics = json.loads((REPO_MODELS / XGB / "metrics.json").read_text())
    assert metrics["independent_evaluation"]["targets_met"] is False


def test_bundled_install_registers_both_models_and_activates_neither(admin, _models, monkeypatch):
    monkeypatch.setattr(get_settings(), "bundled_models_dir", REPO_MODELS)
    with SessionLocal() as db:
        results = install_bundled_models(db)
        db.commit()
        assert {r["model_id"]: (r["ok"], r["action"]) for r in results} == {
            "lr-baseline-v1": (True, "installed"), XGB: (True, "installed")}
        assert db.get(ModelVersion, XGB).status == "registered"
    item = next(m for m in admin.get("/api/v1/models").json()["items"] if m["id"] == XGB)
    assert item["can_activate"] and item["explanation_method"] == "tree_shap"
    assert admin.get("/api/v1/models/status").json()["status_text"] == NOT_TRAINED_STATUS


def test_fresh_install_lets_the_model_warn_once(client, device, admin, _models, monkeypatch):
    monkeypatch.setattr(get_settings(), "bundled_models_dir", REPO_MODELS)
    with SessionLocal() as db:
        assert activate_on_first_install(db, install_bundled_models(db)) == XGB
        db.commit()
    status = admin.get("/api/v1/models/enforcement").json()
    assert status["mode"] == "warn_only", status
    # The README's test link: the model decides, warns instead of blocking, and gives at least two reasons.
    def check(url):
        return client.post("/api/v1/check", headers=device["headers"], json={"url": url}).json()
    for url in ("http://secure-login.paypal.com.verify-account.example/webscr?cmd=_login",
                "http://192.0.2.44/office365/login.php?email=user", "https://xn--pple-43d.example/account/verify"):
        body = check(url)
        assert body["detection"]["mode"] == "trained_model" and body["action"] == "warn" and len(body["reasons"]) >= 2, body
    # Genuine pages the manifest's lower threshold would warn on.
    for url in ("https://netbanking.hdfcbank.com/netbanking/", "https://retail.onlinesbi.sbi/retail/login.htm"):
        assert check(url)["action"] == "allow", url
    rec = _manifest()["recommended_thresholds"]
    thresholds = admin.get("/api/v1/settings").json()["model_thresholds"]
    assert thresholds == {"suspicious": 98.0, "high": round(rec["high"] * 100, 2)}
    with SessionLocal() as db:
        entry = db.query(AuditLog).filter(AuditLog.action == "model.activated").one()
        assert entry.actor_label == "setup" and entry.target_id == XGB

    # Once an administrator has chosen, a later start-up, even a reinstall of the files, changes nothing.
    assert admin.post("/api/v1/models/deactivate").status_code == 200
    shutil.rmtree(_models / XGB)
    with SessionLocal() as db:
        assert activate_on_first_install(db, install_bundled_models(db)) is None
        db.commit()
        assert db.get(ModelVersion, XGB).status != "active"


def test_automatic_activation_can_be_turned_off(_models, monkeypatch):
    monkeypatch.setattr(get_settings(), "bundled_models_dir", REPO_MODELS)
    monkeypatch.setattr(get_settings(), "activate_bundled_model", False)
    with SessionLocal() as db:
        assert activate_on_first_install(db, install_bundled_models(db)) is None
        db.commit()
        assert db.get(ModelVersion, XGB).status == "registered"


def test_activation_with_suggested_thresholds_explanations_history_and_rollback(client, device, admin, _models):
    _install(_models)
    admin.post("/api/v1/models/scan")
    assert admin.get("/api/v1/settings").json()["model_thresholds"] == {"suspicious": 50.0, "high": 80.0}
    r = admin.post(f"/api/v1/models/{XGB}/activate",
                   json={"enforcement": "warn_only", "confirm": True, "reason": "integration test", "apply_recommended_thresholds": True})
    assert r.status_code == 200, r.text
    rec = _manifest()["recommended_thresholds"]
    applied = {"suspicious": round(rec["suspicious"] * 100, 2), "high": round(rec["high"] * 100, 2)}
    assert admin.get("/api/v1/settings").json()["model_thresholds"] == applied
    with SessionLocal() as db:
        entry = db.query(AuditLog).filter(AuditLog.action == "model.activated").order_by(AuditLog.at.desc()).first()
        assert entry.details["model_thresholds"]["to"] == applied

    body = _check(client, device, PHISH)
    det = body["detection"]
    assert det["mode"] == "trained_model" and det["provider_version"] == f"{XGB}@1.0.0"
    assert det["explanation_method"] == "tree_shap"
    # Warnings-only mode: the model's High risk warns instead of blocking.
    assert body["risk_level"] == "high" and body["action"] == "warn" and body["enforcement"]["action_capped"] is True

    # TreeSHAP values, recomputed here with XGBoost itself.
    import xgboost as xgb

    booster = xgb.Booster()
    booster.load_model(str(_models / XGB / "model.json"))
    vec = extract_features(PHISH).vector
    contribs = booster.predict(xgb.DMatrix([vec], feature_names=list(FEATURE_NAMES)), pred_contribs=True)[0]
    expected = dict(zip(FEATURE_NAMES, contribs[:-1].tolist(), strict=True))
    assert det["explanations"]
    for e in det["explanations"]:
        assert e["contribution"] == pytest.approx(round(expected[e["feature"]], 6), abs=1e-5)
        # Plain English: no internal feature names, and the direction matches the sign.
        assert "_" not in e["explanation"]
        assert e["explanation"].endswith("raised the risk estimate." if e["contribution"] > 0 else "lowered the risk estimate.")
    assert body["reasons"]

    v = admin.get(f"/api/v1/verdicts/{body['verdict_id']}").json()
    assert v["detection_mode"] == "trained_model" and v["model_version"] == f"{XGB}@1.0.0"

    # A common legitimate deep link stays allowed at the suggested thresholds.
    low = _check(client, device, "https://docs.python.org/3/library/json.html")
    assert low["detection"]["mode"] == "trained_model" and low["action"] == "allow"

    # Administrator lists still decide before the model.
    admin.post("/api/v1/allowlist", json={"match_type": "host_and_subdomains", "value": "account-update.test", "reason": "test"})
    assert _check(client, device, PHISH)["decision_source"] == "admin_allowlist"

    rb = admin.post(f"/api/v1/models/{XGB}/rollback").json()
    assert rb["status"]["status_text"] == NOT_TRAINED_STATUS
    assert _check(client, device, "https://docs.python.org/3/library/json.html")["detection"]["mode"] == "heuristic"


def test_activation_without_the_option_keeps_thresholds(admin, _models):
    _install(_models)
    admin.post("/api/v1/models/scan")
    assert admin.post(f"/api/v1/models/{XGB}/activate", json={"enforcement": "warn_only", "confirm": True}).status_code == 200
    assert admin.get("/api/v1/settings").json()["model_thresholds"] == {"suspicious": 50.0, "high": 80.0}


def test_suggested_thresholds_refused_for_a_model_without_them(admin, _models):
    _install(_models, "lr-baseline-v1")
    admin.post("/api/v1/models/scan")
    r = admin.post("/api/v1/models/lr-baseline-v1/activate", json={"enforcement": "warn_only", "confirm": True, "apply_recommended_thresholds": True})
    assert r.status_code == 422 and r.json()["error"]["code"] == "no_recommended_thresholds"
    assert admin.get("/api/v1/models/status").json()["status_text"] == NOT_TRAINED_STATUS


def test_tampered_xgboost_artifact_refused(admin, _models):
    d = _install(_models)
    data = json.loads((d / "model.json").read_text())
    data["learner"]["learner_model_param"]["base_score"] = "9E-1"
    (d / "model.json").write_text(json.dumps(data))
    result = admin.post("/api/v1/models/scan").json()["results"][0]
    assert result["ok"] is False and "integrity: SHA-256 mismatch" in result["messages"]


def test_xgboost_retraining_compares_with_the_active_model_and_never_activates(admin, _models, tmp_path):
    import csv

    from app.services.retraining import run_retraining

    _install(_models)
    admin.post("/api/v1/models/scan")
    assert admin.post(f"/api/v1/models/{XGB}/activate", json={"enforcement": "warn_only", "confirm": True}).status_code == 200
    path = tmp_path / "base.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["label", "registrable_domain", *FEATURE_NAMES])
        for i in range(80):
            for label, u in ((1, f"http://secure-login-{i}.paypa1-verify{i}.test/account/verify/update.php?id={i}"),
                             (0, f"https://docs.site{i}.example/guide/chapter-{i % 7}/intro.html")):
                fs = extract_features(u)
                w.writerow([label, fs.metadata["registrable_domain"], *fs.vector])
    with SessionLocal() as db:
        job = run_retraining(db, base_dataset=path, model_id="xgb-retrained-test", algorithm="xgboost", min_per_class=20)
        db.commit()
        status, result = job.status, job.params.get("result")
    assert status == "trained_registered", job.message
    cmp_ = result["comparison_with_active_model"]
    assert cmp_["active_model"] == XGB and cmp_["rows"] == result["test_rows"]
    for part in ("at_console_suspicious_threshold", "at_new_model_suspicious_threshold"):
        assert set(cmp_[part]) == {"threshold", "active_model", "new_model"}
    # The new model is registered; the shipped model stays active.
    items = {m["id"]: m["status"] for m in admin.get("/api/v1/models").json()["items"]}
    assert items["xgb-retrained-test"] == "registered" and items[XGB] == "active"
    assert json.loads((_models / "xgb-retrained-test" / "manifest.json").read_text())["artifact_format"] == "xgboost_json"
