"""Tree models through the real backend: register, activate, explain, roll back.

The models are small test fixtures trained on synthetic vectors inside the test.
They exercise the formats only and are not phishing models.
"""

from __future__ import annotations

import json
import math
import shutil
from pathlib import Path

import numpy as np
import pytest

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features
from phishguard_detection.providers.artifacts import load_model, read_manifest, sha256_file
from phishguard_detection.providers.tree_export import export_sklearn_tree_model, export_xgboost_model

from app.config import get_settings
from app.services.model_registry import NOT_TRAINED_STATUS

PHISH = [f"http://login-verify-{i}.paypa1-secure{i}.test/account/update.php?id={i}" for i in range(60)]
BENIGN = [f"https://www.benign{i}.example/docs/page{i}" for i in range(60)]
PROBE = "http://login-verify-7.paypa1-secure7.test/account/update.php?id=7"


@pytest.fixture()
def models_root():
    root = Path(get_settings().models_dir)
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)


def _xy():
    X = np.array([extract_features(u).vector for u in PHISH + BENIGN], dtype=np.float64)
    return X, np.array([1] * len(PHISH) + [0] * len(BENIGN))


def _write(root: Path, model_id: str, fmt: str, export) -> Path:
    d = root / model_id
    d.mkdir()
    X, y = _xy()
    samples = export(X, y, d / "model.json")
    manifest = {
        "format_version": 1, "model_id": model_id, "model_version": "0.0.1",
        "algorithm": "test fixture, not a phishing model", "artifact_format": fmt, "artifact_file": "model.json",
        "artifact_sha256": sha256_file(d / "model.json"), "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES), "training_date": "2026-12-13",
        "dataset_provenance": "Synthetic URLs on reserved test domains, generated inside the test suite.",
        "metrics": {"precision": 0.5, "recall": 0.5, "f1": 0.5, "false_positive_rate": 0.5},
        "evaluation_methodology": "Test fixture only. Placeholder numbers that exercise the validation code.",
        "verification_samples": samples,
        "recommended_thresholds": {"suspicious": 0.4, "high": 0.9, "selected_on": "validation", "method": "fixture"},
    }
    (d / "manifest.json").write_text(json.dumps(manifest))
    return d


def _gb(X, y, out):
    from sklearn.ensemble import GradientBoostingClassifier

    return export_sklearn_tree_model(GradientBoostingClassifier(n_estimators=15, max_depth=3, random_state=0).fit(X, y), X, out)


def _rf(X, y, out):
    from sklearn.ensemble import RandomForestClassifier

    return export_sklearn_tree_model(RandomForestClassifier(n_estimators=10, max_depth=5, random_state=0).fit(X, y), X, out)


def _xgb(X, y, out):
    xgb = pytest.importorskip("xgboost")
    return export_xgboost_model(xgb.XGBClassifier(n_estimators=15, max_depth=3, n_jobs=1, random_state=0).fit(X, y), X, out)


@pytest.mark.parametrize("model_id, fmt, export, method", [
    ("fixture-gb", "phishguard_tree_json", _gb, "tree_path_contribution"),
    ("fixture-rf", "phishguard_tree_json", _rf, "tree_path_contribution"),
    ("fixture-xgb", "xgboost_json", _xgb, "tree_shap"),
])
def test_tree_model_register_activate_explain_rollback(client, device, admin, models_root, model_id, fmt, export, method):
    d = _write(models_root, model_id, fmt, export)
    scan = admin.post("/api/v1/models/scan").json()["results"]
    assert all(r["ok"] for r in scan), scan
    item = next(m for m in admin.get("/api/v1/models").json()["items"] if m["id"] == model_id)
    assert item["artifact_format"] == fmt and item["explanation_method"] == method
    assert item["recommended_thresholds"]["high"] == 0.9
    assert item["status"] == "registered", "scan must never activate a model"

    r = admin.post(f"/api/v1/models/{model_id}/activate", json={"enforcement": "warn_only", "confirm": True, "reason": "test"})
    assert r.status_code == 200, r.text
    body = client.post("/api/v1/check", json={"url": PROBE}, headers=device["headers"]).json()
    det = body["detection"]
    assert det["mode"] == "trained_model" and det["explanation_method"] == method

    engine = load_model(d, read_manifest(d))
    vector = extract_features(PROBE).vector
    assert det["risk_score"] == pytest.approx(round(engine.predict_proba(vector) * 100, 2))
    bias, contrib = engine.model.contributions(vector)
    expected = dict(zip(FEATURE_NAMES, contrib, strict=True))
    assert det["explanations"]
    for e in det["explanations"]:
        assert e["contribution"] == pytest.approx(round(expected[e["feature"]], 6), abs=1e-6)
    total = bias + sum(contrib)
    p = engine.predict_proba(vector)
    assert (1 / (1 + math.exp(-total)) if fmt == "xgboost_json" or model_id == "fixture-gb" else total) == pytest.approx(p, abs=1e-5)

    # Recommended thresholds are shown, not applied: the console defaults stay 50/80.
    level = "high" if det["risk_score"] >= 80 else "suspicious" if det["risk_score"] >= 50 else "low"
    assert body["risk_level"] == level

    rb = admin.post(f"/api/v1/models/{model_id}/rollback").json()
    assert rb["rolled_back_to"] is None and rb["status"]["status_text"] == NOT_TRAINED_STATUS


def test_tampered_tree_model_refused_at_activation(admin, models_root):
    d = _write(models_root, "fixture-rf", "phishguard_tree_json", _rf)
    admin.post("/api/v1/models/scan")
    raw = json.loads((d / "model.json").read_text())
    raw["trees"][0]["value"] = [1.0 - v for v in raw["trees"][0]["value"]]
    (d / "model.json").write_text(json.dumps(raw))
    m = json.loads((d / "manifest.json").read_text())
    m["artifact_sha256"] = sha256_file(d / "model.json")  # hash rewritten too: samples still catch it
    (d / "manifest.json").write_text(json.dumps(m))
    r = admin.post("/api/v1/models/fixture-rf/activate", json={"enforcement": "warn_only", "confirm": True})
    assert r.status_code == 422
    assert "does not behave as trained" in json.dumps(r.json())


# --- retraining with each algorithm --------------------------------------------------------------------------------

def _base_csv(path: Path) -> Path:
    import csv

    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["label", "registrable_domain", "source", *FEATURE_NAMES])
        for i, u in enumerate(PHISH * 2):
            fs = extract_features(u.replace(".test/", f"x{i}.test/"))
            w.writerow([1, fs.metadata["registrable_domain"], "feedA" if i % 2 else "feedB", *fs.vector])
        for i, u in enumerate(BENIGN * 2):
            fs = extract_features(u if i % 3 else f"https://www.benign{i}.example/")
            w.writerow([0, f"{i}-{fs.metadata['registrable_domain']}", "feedA" if i % 2 else "feedB", *fs.vector])
    return path


@pytest.mark.parametrize("algorithm, fmt, method", [
    ("random_forest", "phishguard_tree_json", "tree_path_contribution"),
    ("extra_trees", "phishguard_tree_json", "tree_path_contribution"),
    ("gradient_boosting", "phishguard_tree_json", "tree_path_contribution"),
    ("xgboost", "xgboost_json", "tree_shap"),
    ("logistic_regression", "skops", "linear_contribution"),
])
def test_retrain_with_each_algorithm(admin, models_root, tmp_path, algorithm, fmt, method):
    if algorithm == "xgboost":
        pytest.importorskip("xgboost")
    from app.db import SessionLocal
    from app.services.retraining import run_retraining

    base = _base_csv(tmp_path / "base.csv")
    with SessionLocal() as db:
        job = run_retraining(db, base_dataset=base, include_feedback=False, model_id=f"t-{algorithm.replace('_', '-')}",
                             algorithm=algorithm, n_estimators=20, min_per_class=20)
        db.commit()
        status, result, msg = job.status, job.params.get("result"), job.message
    assert status == "trained_registered", msg
    assert result["artifact_format"] == fmt and result["shared_domains"] == 0
    assert result["validation_rows"] > 0 and result["test_rows"] > 0
    assert set(result["test_by_source_at_decision"]) <= {"base_dataset:feedA", "base_dataset:feedB"}
    assert set(result["test_by_url_shape_at_decision"]) <= {"host_only", "deep"}
    d = models_root / f"t-{algorithm.replace('_', '-')}"
    manifest = json.loads((d / "manifest.json").read_text())
    assert manifest["artifact_format"] == fmt and manifest["verification_samples"]
    assert manifest["decision_threshold"] == result["decision_threshold"]
    metrics = json.loads((d / "metrics.json").read_text())
    assert metrics["decision_threshold_selected_on"] == "validation (best F1)"
    if manifest.get("recommended_thresholds"):
        rt = manifest["recommended_thresholds"]
        assert rt["selected_on"] == "validation" and 0 < rt["suspicious"] < rt["high"] < 1
    item = next(m for m in admin.get("/api/v1/models").json()["items"] if m["id"] == d.name)
    assert item["status"] == "registered" and item["explanation_method"] == method
    assert admin.get("/api/v1/models/status").json()["status_text"] == NOT_TRAINED_STATUS


def test_retrain_rejects_unknown_algorithm_and_bad_rates(models_root, tmp_path):
    from app.db import SessionLocal
    from app.services.retraining import RetrainingError, run_retraining

    with SessionLocal() as db:
        with pytest.raises(RetrainingError, match="unknown algorithm"):
            run_retraining(db, algorithm="hist_gradient_boosting", model_id="t-bad")
        job = run_retraining(db, base_dataset=_base_csv(tmp_path / "b.csv"), include_feedback=False, model_id="t-bad2",
                             suspicious_fpr=0.01, high_fpr=0.05, min_per_class=20)
        assert job.status == "failed" and "0 < high_fpr < suspicious_fpr" in job.message


def test_threshold_selection_helpers():
    from app.services.retraining import _rate_at, threshold_for_fpr, threshold_max_f1, url_shape

    y = [0] * 100 + [1] * 10
    p = [i / 100 for i in range(100)] + [0.95] * 10
    t = threshold_for_fpr(y, p, 0.05)
    assert _rate_at(y, p, t) <= 0.05 and _rate_at(y, p, t - 0.011) > 0.05
    assert t == pytest.approx(0.945)  # halfway between the cut benign score 0.94 and the next score 0.95
    assert _rate_at(y, p, threshold_for_fpr(y, p, 0.0)) == 0.0
    assert threshold_max_f1(y, p) == pytest.approx(0.945)  # the 0.95 group is flagged; halfway to 0.94
    assert url_shape(extract_features("https://www.example.com/").vector) == "host_only"
    assert url_shape(extract_features("https://www.example.com/a/b").vector) == "deep"
    assert url_shape(extract_features("https://www.example.com/?q=1").vector) == "deep"
