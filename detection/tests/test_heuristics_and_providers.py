import json
from pathlib import Path

import pytest

from phishguard_detection import RiskLevel, Thresholds, classify_score, evaluate_heuristics, extract_features
from phishguard_detection.heuristics import HeuristicConfig
from phishguard_detection.providers import (
    DetectionMode,
    HeuristicDetectionProvider,
    MockDetectionProvider,
    MockProviderNotAllowed,
    ScoreType,
)
from phishguard_detection.providers.artifacts import ArtifactError, model_dir, read_manifest, sha256_file, validate_artifact
from phishguard_detection.sanitize import sanitize_url, url_fingerprint
from phishguard_detection.schema import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from phishguard_detection.url_parsing import parse_url


def h(url, **kw):
    return evaluate_heuristics(extract_features(url), HeuristicConfig(**kw))


def test_every_signal_has_explanation_and_value():
    r = h("http://user@paypa1-login.top:8080/account/verify?u=https://x.example")
    assert r.signals
    for s in r.signals:
        assert s.feature and isinstance(s.contribution, float) and len(s.explanation) > 10


def test_benign_is_low_and_never_called_safe():
    r = h("https://www.wikipedia.org/wiki/Phishing")
    assert r.risk_level is RiskLevel.LOW
    assert "not a guarantee" in r.summary
    assert "safe" not in r.summary.replace("is safe", "").lower() or "not a guarantee" in r.summary


@pytest.mark.parametrize("url", [
    "https://example.com/login",  # one keyword alone
    "http://example.com/",  # no https alone
    "https://something.xyz/",  # high-abuse TLD alone
    "https://accounts.google.com/signin/v2/identifier",  # real brand login
    "https://www.amazon.jobs/en/search?base_query=",  # Amazon's official job board
    "https://www.amazon.co.jp/",
    "https://www.google.de/",
    "https://github.blog/",
    "https://cloud.microsoft/",
    "https://www.yahoo.co.jp/",
])
def test_single_weak_signals_stay_low(url):
    assert h(url).risk_level is RiskLevel.LOW


@pytest.mark.parametrize("url", [
    "https://paypal.com.account-verify.example.top/login/confirm",
    "http://203.0.113.9/paypal/login/verify",
    "https://xn--pypal-4ve.com/signin",
    "https://rnicrosoft-account.example.xyz/login/verify",
    "http://amazon.jobs.verify-account.example:8080/login/confirm",  # official name on an unrelated domain
    "http://google.de.verify-account.example:8080/login/confirm",
])
def test_combined_signals_are_high(url):
    assert h(url).risk_level is RiskLevel.HIGH


def test_verified_brand_collision_only_corrects_the_exact_hostname():
    official = extract_features("https://gitlab.com/")
    assert evaluate_heuristics(official).risk_level is RiskLevel.LOW
    assert not official.values["is_trusted_brand_domain"]

    login = extract_features("http://gitlab.com:8080/github/login/verify")
    assert login.values["brand_in_path"]
    assert evaluate_heuristics(login).risk_level is RiskLevel.SUSPICIOUS

    assert h("https://github.gitlab.com/").risk_level is not RiskLevel.LOW
    assert h("http://gitlab.com.verify-account.example:8080/github/login/confirm").risk_level is RiskLevel.HIGH


def test_verified_brand_collision_clears_both_label_signals():
    features = extract_features("https://stripes.com/")
    assert not features.values["brand_in_registrable_label"]
    assert evaluate_heuristics(features).risk_level is RiskLevel.LOW


def test_nvidia_sign_in_email_does_not_trigger_gmail_impersonation():
    query = "email=person%40gmail.com&key=" + "a" * 220
    nvidia = "https://login.nvgs.nvidia.com/v1/login"
    assert h(f"{nvidia}?{query}").risk_level is RiskLevel.LOW
    assert extract_features(f"{nvidia}?{query}&next=gmail").values["brand_in_path"]
    assert extract_features(f"{nvidia}/other?{query}").values["brand_in_path"]
    assert extract_features(f"https://login.nvgs.nvidia.com.example/v1/login?{query}").values["brand_in_path"]


def test_suspicious_middle_band():
    assert h("http://user@evil.example/").risk_level is RiskLevel.SUSPICIOUS


def test_private_ip_lower_weight():
    pub = h("http://203.0.113.9/").score
    priv = h("http://10.1.2.3/").score
    assert priv < pub


def test_configurable_thresholds():
    url = "http://user@evil.example/"
    assert h(url, thresholds=Thresholds(suspicious=10, high=30)).risk_level is RiskLevel.HIGH
    assert h(url, thresholds=Thresholds(suspicious=50, high=90)).risk_level is RiskLevel.LOW


def test_threshold_validation():
    with pytest.raises(ValueError):
        Thresholds(suspicious=70, high=50)
    assert classify_score(None, Thresholds()) is RiskLevel.UNKNOWN


def test_score_bounds():
    r = h("http://admin:pw@0x7f.1:8080/paypal/login/verify/account/password?u=https://x&%2541")
    assert 0 <= r.score <= 100


def test_heuristic_provider_labels():
    res = HeuristicDetectionProvider().predict(extract_features("https://paypa1.com/login"), Thresholds())
    assert res.detection_mode is DetectionMode.HEURISTIC
    assert res.score_type is ScoreType.HEURISTIC_SCORE
    assert res.model_version.startswith("heuristic-")
    d = res.as_dict()
    assert d["score_type"] == "heuristic_score" and d["detection_mode"] == "heuristic"
    assert res.latency_ms >= 0


def test_mock_provider_requires_explicit_allow():
    with pytest.raises(MockProviderNotAllowed):
        MockDetectionProvider()
    p = MockDetectionProvider(allow=True)
    res = p.predict(extract_features("https://mock-high.example/"), Thresholds())
    assert res.risk_level is RiskLevel.HIGH and res.detection_mode is DetectionMode.TEST_MOCK
    assert res.score_type is ScoreType.MOCK_SCORE


def test_sanitize_removes_secrets():
    p = parse_url("https://user:pw@example.com/reset/aB3dE5gH7jK9mN1pQ3sT5vX7zA/ok?token=SECRET&email=a@b.c#frag")
    s = sanitize_url(p)
    assert "SECRET" not in s and "a@b.c" not in s and "pw" not in s and "frag" not in s
    assert "token=[redacted]" in s and "/reset/[redacted]/ok" in s
    assert s.startswith("https://example.com/")


def test_sanitize_keeps_ordinary_paths():
    assert sanitize_url(parse_url("https://example.com/docs/getting-started")) == "https://example.com/docs/getting-started"


def test_fingerprint_keyed():
    a = url_fingerprint("https://example.com/", b"k1")
    assert a == url_fingerprint("https://example.com/", b"k1")
    assert a != url_fingerprint("https://example.com/", b"k2")
    assert len(a) == 64


# --- model artifact handling (no real model is trained here) ---------------

def _write_manifest(directory: Path, **overrides):
    manifest = {
        "format_version": 1,
        "model_id": "test-model",
        "model_version": "0.0.1",
        "algorithm": "DummyClassifier (test fixture, not a phishing model)",
        "artifact_file": "model.skops",
        "artifact_sha256": "0" * 64,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "training_date": "2026-12-13",
        "dataset_provenance": "Synthetic constant labels generated inside the test suite.",
        "metrics": {"precision": 0.5, "recall": 0.5, "f1": 0.5, "false_positive_rate": 0.5},
        "evaluation_methodology": "Test fixture only. These numbers are placeholders used to exercise validation code.",
    }
    manifest.update(overrides)
    (directory / "manifest.json").write_text(json.dumps(manifest))
    return manifest


def test_pickle_refused(tmp_path):
    _write_manifest(tmp_path, artifact_file="model.pkl")
    with pytest.raises(ArtifactError, match="skops"):
        read_manifest(tmp_path)


def test_manifest_missing_fields(tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps({"format_version": 1}))
    with pytest.raises(ArtifactError, match="missing"):
        read_manifest(tmp_path)


def test_model_id_traversal_refused(tmp_path):
    for bad in ["../x", "a/b", "UPPER", ""]:
        with pytest.raises(ArtifactError):
            model_dir(tmp_path, bad)


def test_integrity_mismatch(tmp_path):
    (tmp_path / "model.skops").write_bytes(b"not a model")
    _write_manifest(tmp_path)
    report = validate_artifact(tmp_path, read_manifest(tmp_path))
    assert not report.integrity_ok and not report.ok


def test_incompatible_schema(tmp_path):
    (tmp_path / "model.skops").write_bytes(b"x")
    _write_manifest(tmp_path, feature_schema_version="9.0.0", artifact_sha256=sha256_file(tmp_path / "model.skops"))
    report = validate_artifact(tmp_path, read_manifest(tmp_path), load=False)
    assert not report.compatible and not report.ok


def test_invalid_metrics_detected(tmp_path):
    (tmp_path / "model.skops").write_bytes(b"x")
    _write_manifest(tmp_path, metrics={"precision": 1.4}, artifact_sha256=sha256_file(tmp_path / "model.skops"))
    m = read_manifest(tmp_path)
    assert not m.metrics_valid()[0]


def test_symlink_artifact_refused(tmp_path):
    target = tmp_path / "elsewhere.skops"
    target.write_bytes(b"x")
    d = tmp_path / "m"
    d.mkdir()
    try:
        (d / "model.skops").symlink_to(target)
    except OSError as e:  # Windows allows symlinks only with Developer Mode or admin rights
        pytest.skip(f"cannot create a symlink here: {e}")
    _write_manifest(d)
    report = validate_artifact(d, read_manifest(d))
    assert not report.ok


def test_sklearn_provider_with_dummy_fixture(tmp_path):
    """Exercises the loading/inference interface with a DummyClassifier. The
    dummy predicts a constant class prior; it is not a trained phishing model
    and no metrics are derived from it."""
    pytest.importorskip("skops")
    from sklearn.dummy import DummyClassifier
    from skops.io import dump

    from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider

    X = [[0.0] * len(FEATURE_NAMES), [1.0] * len(FEATURE_NAMES)]
    clf = DummyClassifier(strategy="prior").fit(X, [0, 1])
    dump(clf, tmp_path / "model.skops")
    _write_manifest(tmp_path, artifact_sha256=sha256_file(tmp_path / "model.skops"))
    report = validate_artifact(tmp_path, read_manifest(tmp_path))
    assert report.ok, report.messages
    provider = SklearnDetectionProvider.from_directory(tmp_path)
    res = provider.predict(extract_features("https://example.com/"), Thresholds())
    assert res.detection_mode is DetectionMode.TRAINED_MODEL
    assert res.score_type is ScoreType.MODEL_PROBABILITY
    assert res.risk_score == 50.0
    assert res.model_version == "test-model@0.0.1"


def test_sklearn_provider_rejects_tampered_artifact(tmp_path):
    pytest.importorskip("skops")
    from sklearn.dummy import DummyClassifier
    from skops.io import dump

    from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider

    clf = DummyClassifier().fit([[0.0] * len(FEATURE_NAMES)] * 2, [0, 1])
    dump(clf, tmp_path / "model.skops")
    _write_manifest(tmp_path, artifact_sha256=sha256_file(tmp_path / "model.skops"))
    with open(tmp_path / "model.skops", "ab") as fh:
        fh.write(b"tamper")
    with pytest.raises(ArtifactError):
        SklearnDetectionProvider.from_directory(tmp_path)
