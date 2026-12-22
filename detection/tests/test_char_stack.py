"""Stacked model format (xgboost_char_stack): a character CNN's score is a 64th XGBoost input.

The model is a small fixture trained on random numbers inside the test. It checks
loading, scoring, explanations and refusals, and says nothing about phishing detection.
"""

from __future__ import annotations

import json
import math

import numpy as np
import pytest

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features
from phishguard_detection.explanations import explain, sentence_coverage
from phishguard_detection.providers import char_model as cm
from phishguard_detection.providers import artifacts
from phishguard_detection.providers.artifacts import ArtifactError, load_model, read_manifest, sha256_file, validate_artifact
from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider
from phishguard_detection.providers.xgboost_model import XGBoostFormatError, XGBoostModel
from phishguard_detection.verdicts import Thresholds

xgb = pytest.importorskip("xgboost")

NAMES = [*FEATURE_NAMES, cm.CHAR_FEATURE]
URLS = [f"http://secure-login-{i}.paypa1-verify{i}.test/account/update.php?id={i}" for i in range(6)] + \
       [f"https://www.benign-site{i}.example/docs/page{i}" for i in range(6)]


def _cnn_dict(texts, seed=0):
    rng = np.random.default_rng(seed)
    V, E = len(cm.VOCAB) + 2, 8
    d = {"architecture": cm.ARCHITECTURE, "vocab": cm.VOCAB, "max_len": 40,
         "embedding": cm.encode_array(rng.normal(size=(V, E))),
         "convs": [{"weight": cm.encode_array(rng.normal(size=(4, E, k))), "bias": cm.encode_array(rng.normal(size=4))} for k in (3, 5)],
         "dense": [{"weight": cm.encode_array(rng.normal(size=(3, 8))), "bias": cm.encode_array(rng.normal(size=3))},
                   {"weight": cm.encode_array(rng.normal(size=(1, 3))), "bias": cm.encode_array(rng.normal(size=1))}]}
    m = cm.CharCNN(d, check_samples=False)
    d["samples"] = [{"text": t, "score": float(s)} for t, s in zip(texts, m.scores(texts), strict=True)]
    return d


def _booster(n_columns, names, tmp_path):
    rng = np.random.default_rng(1)
    X = rng.random((300, n_columns)) * 3
    y = (X[:, n_columns - 1] + 0.3 * X[:, 0] > 1.7).astype(int)  # the last column carries the signal
    model = xgb.XGBClassifier(n_estimators=20, max_depth=3, learning_rate=0.3, random_state=0, n_jobs=1).fit(X, y)
    model.get_booster().feature_names = list(names)
    path = tmp_path / "plain.json"
    model.get_booster().save_model(str(path))
    return model.get_booster(), path.read_bytes()


def _manifest(d, fmt, names, samples):
    manifest = {
        "format_version": 1, "model_id": d.name, "model_version": "0.0.1-fixture", "algorithm": "test fixture",
        "artifact_format": fmt, "artifact_file": "model.json", "artifact_sha256": sha256_file(d / "model.json"),
        "feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_names": list(names), "training_date": "2026-12-13",
        "dataset_provenance": "synthetic test fixture, not a real model",
        "metrics": {"precision": 0.5, "recall": 0.5, "f1": 0.5, "false_positive_rate": 0.5},
        "evaluation_methodology": "test fixture only; metrics are placeholders for the format test",
        "verification_samples": samples,
    }
    (d / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return d


def _stack(tmp_path, name="fixture-stack", mutate_cnn=None, models=1):
    """A registered-style directory holding a stacked model (an ensemble of `models` character models when above 1)."""
    d = tmp_path / name
    d.mkdir()
    texts = [cm.text_for(extract_features(u)) for u in URLS]
    cnn_dict = _cnn_dict(texts) if models == 1 else [_cnn_dict(texts, seed) for seed in range(models)]
    booster, xgb_bytes = _booster(len(NAMES), NAMES, tmp_path)
    cnn = cm.CharCNN(cnn_dict) if models == 1 else cm.CharEnsemble(cnn_dict)
    samples = []
    for u in URLS:
        fs = extract_features(u)
        vec = fs.vector + [cnn.score(cm.text_for(fs))]
        p = float(booster.predict(xgb.DMatrix(np.array([vec]), feature_names=NAMES))[0])
        samples.append({"features": vec, "probability": p})
    if mutate_cnn:
        mutate_cnn(cnn_dict)
    (d / "model.json").write_bytes(cm.write_bundle(xgb_bytes, cnn_dict) if not mutate_cnn else _raw_bundle(xgb_bytes, cnn_dict))
    return _manifest(d, "xgboost_char_stack", NAMES, samples)


def _raw_bundle(xgb_bytes, cnn_dict):  # like write_bundle, without its own load check, to build broken files
    return json.dumps({"phishguard_format": cm.FORMAT, "format_version": cm.FORMAT_VERSION, "char_feature": cm.CHAR_FEATURE,
                       "char_model": cnn_dict, "xgboost": json.loads(xgb_bytes)}).encode()


def test_constants_match_char_model():
    assert (artifacts.CHAR_STACK, artifacts.CHAR_FEATURE) == (cm.FORMAT, cm.CHAR_FEATURE)
    assert artifacts.ARTIFACT_FORMATS[cm.FORMAT] == ".json" and cm.FORMAT in artifacts.SAMPLES_REQUIRED


def test_stacked_model_loads_and_scores_the_64_input_vector(tmp_path):
    d = _stack(tmp_path)
    report = validate_artifact(d, read_manifest(d))
    assert report.ok and report.explanation_method == "tree_shap", report.messages
    assert any(m.startswith("verification: 12 samples") for m in report.messages)

    provider = SklearnDetectionProvider.from_directory(d)
    fs = extract_features(URLS[2])
    vector = provider.vector_for(fs)
    cnn = provider._engine.cnn
    assert len(vector) == 64 and vector[:63] == fs.vector and vector[63] == cnn.score(cm.text_for(fs))
    res = provider.predict(fs, Thresholds(suspicious=50, high=80))
    assert res.risk_score == pytest.approx(provider.probability(vector) * 100, abs=0.01)
    assert res.explanation_method == "tree_shap" and provider.explanation_units == "log_odds"


def test_contributions_add_up_and_name_the_character_score(tmp_path):
    d = _stack(tmp_path)
    provider = SklearnDetectionProvider.from_directory(d)
    engine = provider._engine
    for url in URLS[::3]:
        vector = provider.vector_for(extract_features(url))
        bias, contrib = engine.model.contributions(vector)
        assert len(contrib) == 64
        assert math.isclose(1 / (1 + math.exp(-(bias + sum(contrib)))), engine.predict_proba(vector), abs_tol=1e-5)
        by_name = {n: c for n, c, _ in engine.contributions(vector)}
        assert list(by_name) == NAMES
    res = provider.predict(extract_features(URLS[0]), Thresholds(50, 80))
    entry = next(e for e in res.explanations if e["feature"] == "char_model_score")
    assert entry["value"] == pytest.approx(provider.vector_for(extract_features(URLS[0]))[63])
    assert entry["explanation"].startswith("The letters and words in this address look like ")
    assert entry["explanation"].endswith(("raised the risk estimate.", "lowered the risk estimate."))


def test_char_model_score_sentences():
    assert explain("char_model_score", 0.9, 0.4) == (
        "The letters and words in this address look like phishing addresses the model learned from, which raised the risk estimate.")
    assert explain("char_model_score", 0.1, -0.4) == (
        "The letters and words in this address look like ordinary addresses, which lowered the risk estimate.")
    # the sentence follows the direction, not the raw score
    assert explain("char_model_score", 0.7, -0.4).startswith("The letters and words in this address look like ordinary addresses")
    assert sentence_coverage() == set(FEATURE_NAMES)  # the schema features keep their own check


def test_tampered_bundle_is_refused(tmp_path):
    d = _stack(tmp_path)
    (d / "model.json").write_bytes((d / "model.json").read_bytes().replace(b'"max_len": 40', b'"max_len": 41', 1))
    report = validate_artifact(d, read_manifest(d))
    assert not report.ok and "integrity: SHA-256 mismatch" in report.messages
    with pytest.raises(ArtifactError, match="SHA-256"):
        load_model(d, read_manifest(d))


def test_character_model_that_does_not_reproduce_its_samples_is_refused(tmp_path):
    def break_sample(c):
        c["samples"][0]["score"] = 1.0 - c["samples"][0]["score"]

    d = _stack(tmp_path, mutate_cnn=break_sample)  # hash matches the broken file
    report = validate_artifact(d, read_manifest(d))
    assert not report.ok and any("does not reproduce its samples" in m for m in report.messages)
    with pytest.raises(ArtifactError, match="does not reproduce its samples"):
        SklearnDetectionProvider.from_directory(d)


def test_stacked_model_needs_samples_and_the_exact_64_names(tmp_path):
    d = _stack(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    (d / "manifest.json").write_text(json.dumps({**m, "verification_samples": []}))
    with pytest.raises(ArtifactError, match="requires verification_samples"):
        read_manifest(d)
    (d / "manifest.json").write_text(json.dumps({**m, "feature_names": [*reversed(FEATURE_NAMES), cm.CHAR_FEATURE]}))
    assert not validate_artifact(d, read_manifest(d)).compatible
    (d / "manifest.json").write_text(json.dumps({**m, "feature_names": list(FEATURE_NAMES)[:-1] + ["x", cm.CHAR_FEATURE]}))
    assert not validate_artifact(d, read_manifest(d)).compatible


def test_stacked_model_with_a_plain_63_feature_booster_is_refused(tmp_path):
    d = _stack(tmp_path)
    _, plain63 = _booster(63, FEATURE_NAMES, tmp_path)
    cnn_dict = _cnn_dict(["a.example/"])
    (d / "model.json").write_bytes(_raw_bundle(plain63, cnn_dict))
    m = json.loads((d / "manifest.json").read_text())
    m["artifact_sha256"] = sha256_file(d / "model.json")
    (d / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(ArtifactError, match="feature_names"):
        load_model(d, read_manifest(d))


def test_char_model_score_is_refused_in_a_plain_xgboost_json_model(tmp_path):
    _, data = _booster(64, NAMES, tmp_path)
    with pytest.raises(XGBoostFormatError, match="feature_names"):
        XGBoostModel.from_bytes(data)
    d = tmp_path / "plain-64"
    d.mkdir()
    (d / "model.json").write_bytes(data)
    vec = [0.0] * 64
    _manifest(d, "xgboost_json", NAMES, [{"features": vec, "probability": 0.5}])
    report = validate_artifact(d, read_manifest(d))
    assert not report.ok and not report.compatible


def test_plain_xgboost_json_still_loads_and_uses_the_plain_vector(tmp_path):
    booster, data = _booster(63, FEATURE_NAMES, tmp_path)
    d = tmp_path / "plain-63"
    d.mkdir()
    (d / "model.json").write_bytes(data)
    fs = extract_features(URLS[0])
    p = float(booster.predict(xgb.DMatrix(np.array([fs.vector]), feature_names=list(FEATURE_NAMES)))[0])
    _manifest(d, "xgboost_json", FEATURE_NAMES, [{"features": fs.vector, "probability": p}])
    assert validate_artifact(d, read_manifest(d)).ok
    provider = SklearnDetectionProvider.from_directory(d)
    assert provider.vector_for(fs) == fs.vector
    assert not hasattr(provider._engine, "vector_for")


def test_ensemble_of_character_models_averages_their_logits(tmp_path):
    d = _stack(tmp_path, models=3)
    assert validate_artifact(d, read_manifest(d)).ok
    provider = SklearnDetectionProvider.from_directory(d)
    ens = provider._engine.cnn
    assert isinstance(ens, cm.CharEnsemble) and len(ens.models) == 3
    fs = extract_features(URLS[1])
    text = cm.text_for(fs)
    z = float(np.mean([m.text_logits([text])[0] for m in ens.models]))
    assert ens.score(text) == pytest.approx(1 / (1 + math.exp(-z)))
    assert provider.vector_for(fs)[63] == ens.score(text)
    res = provider.predict(fs, Thresholds(suspicious=50, high=80))
    assert res.risk_score == pytest.approx(provider.probability(provider.vector_for(fs)) * 100, abs=0.01)


def test_ensemble_needs_one_to_five_models_in_a_version_2_file():
    d = _cnn_dict(["a"])
    for bad in ([], [d] * 6, d):
        with pytest.raises(cm.CharModelError):
            cm.CharEnsemble(bad)
    with pytest.raises(cm.CharModelError):  # version 2 holds a list under char_models
        cm.read_bundle({"phishguard_format": cm.FORMAT, "format_version": cm.ENSEMBLE_VERSION, "char_feature": cm.CHAR_FEATURE,
                        "char_model": d, "xgboost": {}})
