"""A stacked model (xgboost_char_stack) through the real backend: register, activate, check, retraining comparison.

The model is a small fixture trained on random numbers inside the test; it exercises the format only.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import numpy as np
import pytest

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features
from phishguard_detection.providers import char_model as cm
from phishguard_detection.providers.artifacts import sha256_file
from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider

from app.config import get_settings

xgb = pytest.importorskip("xgboost")

NAMES = [*FEATURE_NAMES, cm.CHAR_FEATURE]
PROBE = "http://login-verify-7.paypa1-secure7.test/account/update.php?id=7"
PAGE = "https://news.example.test/weekly/update"  # not rated High by the rules, which would decide instead
URLS = [PROBE, "https://www.benign3.example/docs/page3", "http://secure-1.paypa1-verify1.test/a.php"]


@pytest.fixture()
def models_root():
    root = Path(get_settings().models_dir)
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)


def _write_stack(root: Path, model_id: str) -> Path:
    d = root / model_id
    d.mkdir()
    rng = np.random.default_rng(0)
    V, E = len(cm.VOCAB) + 2, 8
    texts = [cm.text_for(extract_features(u)) for u in URLS]
    cnn_dict = {"architecture": cm.ARCHITECTURE, "vocab": cm.VOCAB, "max_len": 40,
                "embedding": cm.encode_array(rng.normal(size=(V, E))),
                "convs": [{"weight": cm.encode_array(rng.normal(size=(4, E, k))), "bias": cm.encode_array(rng.normal(size=4))} for k in (3, 5)],
                "dense": [{"weight": cm.encode_array(rng.normal(size=(3, 8))), "bias": cm.encode_array(rng.normal(size=3))},
                          {"weight": cm.encode_array(rng.normal(size=(1, 3))), "bias": cm.encode_array(rng.normal(size=1))}]}
    cnn = cm.CharCNN(cnn_dict, check_samples=False)
    cnn_dict["samples"] = [{"text": t, "score": float(s)} for t, s in zip(texts, cnn.scores(texts), strict=True)]

    X = rng.random((300, 64)) * 3
    y = (X[:, 63] + 0.3 * X[:, 0] > 1.7).astype(int)
    model = xgb.XGBClassifier(n_estimators=20, max_depth=3, learning_rate=0.3, random_state=0, n_jobs=1).fit(X, y)
    booster = model.get_booster()
    booster.feature_names = NAMES
    booster.save_model(str(d / "plain.json"))
    (d / "model.json").write_bytes(cm.write_bundle((d / "plain.json").read_bytes(), cnn_dict))
    (d / "plain.json").unlink()

    samples = []
    for u in URLS:
        fs = extract_features(u)
        vec = fs.vector + [cnn.score(cm.text_for(fs))]
        samples.append({"features": vec, "probability": float(booster.predict(xgb.DMatrix(np.array([vec]), feature_names=NAMES))[0])})
    manifest = {
        "format_version": 1, "model_id": model_id, "model_version": "0.0.1",
        "algorithm": "test fixture, not a phishing model", "artifact_format": cm.FORMAT, "artifact_file": "model.json",
        "artifact_sha256": sha256_file(d / "model.json"), "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": NAMES, "training_date": "2026-12-13",
        "dataset_provenance": "Random numbers and synthetic URLs, generated inside the test suite.",
        "metrics": {"precision": 0.5, "recall": 0.5, "f1": 0.5, "false_positive_rate": 0.5},
        "evaluation_methodology": "Test fixture only. Placeholder numbers that exercise the validation code.",
        "verification_samples": samples,
    }
    (d / "manifest.json").write_text(json.dumps(manifest))
    return d


def test_stacked_model_registers_activates_and_explains(client, device, admin, models_root):
    d = _write_stack(models_root, "fixture-stack")
    scan = admin.post("/api/v1/models/scan").json()["results"]
    assert all(r["ok"] for r in scan), scan
    item = next(m for m in admin.get("/api/v1/models").json()["items"] if m["id"] == "fixture-stack")
    assert item["artifact_format"] == cm.FORMAT and item["explanation_method"] == "tree_shap"
    assert item["status"] == "registered" and item["compatible"]

    r = admin.post("/api/v1/models/fixture-stack/activate", json={"enforcement": "warn_only", "confirm": True, "reason": "test"})
    assert r.status_code == 200, r.text
    det = client.post("/api/v1/check", json={"url": PAGE}, headers=device["headers"]).json()["detection"]
    assert det["mode"] == "trained_model" and det["explanation_method"] == "tree_shap"

    provider = SklearnDetectionProvider.from_directory(d)
    fs = extract_features(PAGE)
    assert det["risk_score"] == pytest.approx(round(provider.probability(provider.vector_for(fs)) * 100, 2))
    assert any(e["feature"] == cm.CHAR_FEATURE for e in det["explanations"])


def test_retraining_comparison_says_it_cannot_score_a_stacked_active_model(admin, models_root):
    _write_stack(models_root, "fixture-stack")
    admin.post("/api/v1/models/scan")
    assert admin.post("/api/v1/models/fixture-stack/activate", json={"enforcement": "warn_only", "confirm": True}).status_code == 200
    from app.db import SessionLocal
    from app.services.retraining import compare_with_active

    with SessionLocal() as db:
        out = compare_with_active(db, np.zeros((4, 63)), [0, 1, 0, 1], [0.1, 0.9, 0.2, 0.8], 0.5)
    assert out["active_model"] == "fixture-stack" and "error" not in out
    assert "reads the address text" in out["note"] and "at_console_suspicious_threshold" not in out
