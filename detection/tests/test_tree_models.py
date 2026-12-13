"""Tree model formats: PhishGuard tree JSON (scikit-learn) and XGBoost JSON.

The models here are small test fixtures trained on synthetic feature vectors.
They exist to check loading, inference, explanations and refusals, and say
nothing about phishing detection.
"""

from __future__ import annotations

import copy
import json
import math

import numpy as np
import pytest

from phishguard_detection import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, extract_features
from phishguard_detection.providers.artifacts import (
    ArtifactError,
    load_model,
    read_manifest,
    sha256_file,
    validate_artifact,
)
from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider
from phishguard_detection.providers.tree_ensemble import TreeEnsembleModel, TreeFormatError
from phishguard_detection.providers.tree_export import ExportError, export_sklearn_tree_model, export_xgboost_model
from phishguard_detection.verdicts import Thresholds

sklearn = pytest.importorskip("sklearn")

PHISH = [f"http://secure-login-{i}.paypa1-verify{i}.test/account/verify/update.php?id={i}" for i in range(80)]
BENIGN = [f"https://www.benign-site{i}.example/docs/page{i}" for i in range(80)]


def _data():
    X = np.array([extract_features(u).vector for u in PHISH + BENIGN], dtype=np.float64)
    y = np.array([1] * len(PHISH) + [0] * len(BENIGN))
    rng = np.random.default_rng(0)
    noise = rng.random((200, len(FEATURE_NAMES))) * 40
    return np.vstack([X, noise]), np.concatenate([y, (noise[:, 0] > 20).astype(int)])


def _sklearn_models():
    from sklearn.ensemble import ExtraTreesClassifier, GradientBoostingClassifier, RandomForestClassifier
    from sklearn.tree import DecisionTreeClassifier

    return {
        "decision_tree": DecisionTreeClassifier(max_depth=5, random_state=0),
        "random_forest": RandomForestClassifier(n_estimators=15, max_depth=6, random_state=0),
        "extra_trees": ExtraTreesClassifier(n_estimators=15, max_depth=6, random_state=0),
        "gradient_boosting": GradientBoostingClassifier(n_estimators=20, max_depth=3, random_state=0),
    }


def _write(tmp_path, model_id, fmt, artifact, samples, **extra):
    d = tmp_path / model_id
    manifest = {
        "format_version": 1, "model_id": model_id, "model_version": "0.0.1-fixture",
        "algorithm": "test fixture", "artifact_format": fmt, "artifact_file": artifact,
        "artifact_sha256": sha256_file(d / artifact), "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES), "training_date": "2026-12-13",
        "dataset_provenance": "synthetic test fixture, not a real model",
        "metrics": {"precision": 0.5, "recall": 0.5, "f1": 0.5, "false_positive_rate": 0.5},
        "evaluation_methodology": "test fixture only; metrics are placeholders for the format test",
        "verification_samples": samples, **extra,
    }
    (d / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return d


@pytest.mark.parametrize("kind", ["decision_tree", "random_forest", "extra_trees", "gradient_boosting"])
def test_sklearn_tree_export_loads_explains_and_matches(tmp_path, kind):
    X, y = _data()
    model = _sklearn_models()[kind].fit(X, y)
    d = tmp_path / f"fixture-{kind.replace('_', '-')}"
    d.mkdir()
    samples = export_sklearn_tree_model(model, X, d / "model.json")
    d = _write(tmp_path, d.name, "phishguard_tree_json", "model.json", samples)
    report = validate_artifact(d, read_manifest(d))
    assert report.ok, report.messages
    assert "load: tree model read as data (no code loaded)" in report.messages
    assert any(m.startswith("verification: ") for m in report.messages)

    engine = load_model(d, read_manifest(d))
    expected = model.predict_proba(X)[:, 1]
    got = np.array([engine.predict_proba(row.tolist()) for row in X])
    assert np.max(np.abs(expected - got)) < 1e-9

    # Path contributions are exact: bias + contributions = output, per link.
    for row in X[:: max(1, len(X) // 20)]:
        bias, contrib = engine.model.contributions(row.tolist())
        total = bias + sum(contrib)
        p = engine.predict_proba(row.tolist())
        if kind == "gradient_boosting":
            assert math.isclose(1 / (1 + math.exp(-total)), p, rel_tol=0, abs_tol=1e-9)
        else:
            assert math.isclose(total, p, rel_tol=0, abs_tol=1e-9)

    provider = SklearnDetectionProvider.from_directory(d)
    res = provider.predict(extract_features(PHISH[3]), Thresholds(suspicious=50, high=80))
    assert res.explanation_method == "tree_path_contribution"
    assert res.explanations and all(e["feature"] in FEATURE_NAMES for e in res.explanations)
    assert res.risk_score == round(provider.probability(extract_features(PHISH[3]).vector) * 100, 2)


def test_xgboost_json_loads_and_explains_with_tree_shap(tmp_path):
    xgb = pytest.importorskip("xgboost")
    X, y = _data()
    model = xgb.XGBClassifier(n_estimators=25, max_depth=3, learning_rate=0.3, random_state=0, n_jobs=1).fit(X, y)
    d = tmp_path / "fixture-xgb"
    d.mkdir()
    samples = export_xgboost_model(model, X, d / "model.json")
    d = _write(tmp_path, "fixture-xgb", "xgboost_json", "model.json", samples)
    report = validate_artifact(d, read_manifest(d))
    assert report.ok, report.messages
    engine = load_model(d, read_manifest(d))
    expected = model.predict_proba(X)[:, 1]
    got = np.array([engine.predict_proba(row.tolist()) for row in X])
    assert np.max(np.abs(expected - got)) < 1e-6
    for row in X[::30]:
        bias, contrib = engine.model.contributions(row.tolist())
        assert math.isclose(1 / (1 + math.exp(-(bias + sum(contrib)))), engine.predict_proba(row.tolist()), abs_tol=1e-5)
    res = SklearnDetectionProvider.from_directory(d).predict(extract_features(PHISH[0]), Thresholds(50, 80))
    assert res.explanation_method == "tree_shap" and res.explanations


def _tree_fixture(tmp_path):
    from sklearn.ensemble import RandomForestClassifier

    X, y = _data()
    model = RandomForestClassifier(n_estimators=5, max_depth=4, random_state=0).fit(X, y)
    d = tmp_path / "fixture-rf"
    d.mkdir()
    samples = export_sklearn_tree_model(model, X, d / "model.json")
    return _write(tmp_path, "fixture-rf", "phishguard_tree_json", "model.json", samples), X


def test_tree_json_refuses_tampered_values_even_with_a_fixed_hash(tmp_path):
    d, _ = _tree_fixture(tmp_path)
    raw = json.loads((d / "model.json").read_text())
    raw["trees"][0]["value"] = [1.0 - v for v in raw["trees"][0]["value"]]
    (d / "model.json").write_text(json.dumps(raw))
    # Attacker also rewrites the hash: the verification samples still catch it.
    m = json.loads((d / "manifest.json").read_text())
    m["artifact_sha256"] = sha256_file(d / "model.json")
    (d / "manifest.json").write_text(json.dumps(m))
    report = validate_artifact(d, read_manifest(d))
    assert not report.ok and any("does not behave as trained" in msg for msg in report.messages)
    # The provider the server builds at runtime checks the samples too.
    from phishguard_detection.providers.artifacts import ArtifactError
    from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider

    with pytest.raises(ArtifactError, match="does not behave as trained"):
        SklearnDetectionProvider.from_directory(d)


def test_tree_json_hash_mismatch_refused(tmp_path):
    d, _ = _tree_fixture(tmp_path)
    (d / "model.json").write_text((d / "model.json").read_text().replace('"value":[', '"value":[ ', 1))
    report = validate_artifact(d, read_manifest(d))
    assert not report.ok and "integrity: SHA-256 mismatch" in report.messages


@pytest.mark.parametrize("mutate, message", [
    (lambda r: r["trees"][0]["children_left"].__setitem__(0, 0), "children must point forward"),
    (lambda r: r["trees"][0]["feature"].__setitem__(0, 99), "split feature out of range"),
    (lambda r: r["trees"][0]["threshold"].__setitem__(0, "1e999"), "finite number"),
    (lambda r: r["trees"][0]["value"].__setitem__(0, 2.0), "probabilities between 0 and 1"),
    (lambda r: r.__setitem__("kind", "hist_gradient_boosting"), "unsupported model kind"),
    (lambda r: r.__setitem__("feature_names", list(reversed(FEATURE_NAMES))), "feature schema"),
    (lambda r: r.__setitem__("format", "pickle"), "not a phishguard-tree-ensemble file"),
])
def test_tree_json_structure_checks(tmp_path, mutate, message):
    d, _ = _tree_fixture(tmp_path)
    raw = json.loads((d / "model.json").read_text())
    bad = copy.deepcopy(raw)
    mutate(bad)
    with pytest.raises(TreeFormatError, match=message):
        TreeEnsembleModel.from_dict(bad)


def test_tree_formats_require_verification_samples(tmp_path):
    d, _ = _tree_fixture(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    m["verification_samples"] = []
    (d / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(ArtifactError, match="requires verification_samples"):
        read_manifest(d)


def test_json_artifact_needs_a_declared_format_and_pickle_stays_refused(tmp_path):
    d, _ = _tree_fixture(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    del m["artifact_format"]
    (d / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(ArtifactError, match="needs artifact_format"):
        read_manifest(d)
    m["artifact_format"] = "xgboost_json"
    m["artifact_file"] = "model.pkl"
    (d / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(ArtifactError, match="pickle/joblib are refused"):
        read_manifest(d)


def test_xgboost_refuses_wrong_objective_binary_format_and_feature_names(tmp_path):
    xgb = pytest.importorskip("xgboost")
    from phishguard_detection.providers.xgboost_model import XGBoostFormatError, XGBoostModel, check_xgboost_json

    X, y = _data()
    model = xgb.XGBClassifier(n_estimators=3, max_depth=2, n_jobs=1).fit(X, y)
    model.get_booster().feature_names = list(FEATURE_NAMES)
    good = tmp_path / "m.json"
    model.get_booster().save_model(str(good))
    raw = json.loads(good.read_text())
    check_xgboost_json(good.read_bytes())

    for edit, msg in [
        (lambda r: r["learner"]["objective"].__setitem__("name", "reg:squarederror"), "binary:logistic"),
        (lambda r: r["learner"].__setitem__("feature_names", [f"f{i}" for i in range(35)]), "feature_names"),
        (lambda r: r["learner"]["learner_model_param"].__setitem__("num_feature", "34"), "features"),
        (lambda r: r["learner"]["gradient_booster"].__setitem__("name", "gblinear"), "gbtree"),
    ]:
        bad = copy.deepcopy(raw)
        edit(bad)
        with pytest.raises(XGBoostFormatError, match=msg):
            check_xgboost_json(json.dumps(bad).encode())
    ubj = tmp_path / "m.ubj"
    model.get_booster().save_model(str(ubj))
    with pytest.raises(XGBoostFormatError, match="JSON"):
        XGBoostModel.from_bytes(ubj.read_bytes())


def test_unsupported_sklearn_models_are_not_exported(tmp_path):
    from sklearn.ensemble import HistGradientBoostingClassifier

    X, y = _data()
    with pytest.raises(ExportError, match="XGBoost instead of HistGradientBoosting"):
        export_sklearn_tree_model(HistGradientBoostingClassifier(max_iter=5).fit(X, y), X, tmp_path / "m.json")


def test_skops_still_refuses_sklearn_trees(tmp_path):
    """The skops path is unchanged: a forest saved with skops is refused."""
    from skops.io import dump
    from sklearn.ensemble import RandomForestClassifier

    X, y = _data()
    d = tmp_path / "rf-skops"
    d.mkdir()
    dump(RandomForestClassifier(n_estimators=3, random_state=0).fit(X, y), d / "model.skops")
    m = {"format_version": 1, "model_id": "rf-skops", "model_version": "1", "algorithm": "rf",
         "artifact_file": "model.skops", "artifact_sha256": sha256_file(d / "model.skops"),
         "feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_names": list(FEATURE_NAMES),
         "training_date": "2026-12-13", "dataset_provenance": "synthetic fixture",
         "metrics": {"precision": 0.5, "recall": 0.5, "f1": 0.5, "false_positive_rate": 0.5},
         "evaluation_methodology": "test fixture only, placeholder metrics"}
    (d / "manifest.json").write_text(json.dumps(m))
    report = validate_artifact(d, read_manifest(d))
    assert not report.ok and any("not trusted: sklearn.tree._tree.Tree" in msg for msg in report.messages)


def test_recommended_thresholds_are_validated(tmp_path):
    d, _ = _tree_fixture(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    m["recommended_thresholds"] = {"suspicious": 0.31, "high": 0.72, "selected_on": "validation", "method": "fpr <= 1%"}
    (d / "manifest.json").write_text(json.dumps(m))
    assert read_manifest(d).recommended_thresholds["high"] == 0.72
    m["recommended_thresholds"] = {"suspicious": 0.8, "high": 0.5}
    (d / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(ArtifactError, match="0 < suspicious < high < 1"):
        read_manifest(d)
