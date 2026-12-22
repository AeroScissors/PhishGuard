"""Controlled model artifact loading.

Artifacts live in a server-controlled directory, one sub-directory per model:

    <models_dir>/<model_id>/manifest.json
    <models_dir>/<model_id>/model.skops | model.json

Four artifact formats are accepted, named by the manifest's
``artifact_format`` (``skops`` when it is absent and the file ends in .skops):

* ``skops``: loaded with skops restricted to the types skops trusts by default.
  Any other type makes loading fail. PhishGuard does not widen that list, so
  scikit-learn tree models (whose internal tree type skops does not trust) use
  the next format instead.
* ``phishguard_tree_json``: scikit-learn tree ensembles as plain JSON data,
  read without importing scikit-learn (see ``tree_ensemble.py``).
* ``xgboost_json``: XGBoost's own JSON model format, structure-checked before
  XGBoost reads it (see ``xgboost_model.py``).
* ``xgboost_char_stack``: one JSON file with an XGBoost model and a character
  model whose score is its 64th input (see ``char_model.py``).

Pickle, joblib and binary model files are refused for every format. The
artifact's SHA-256 must match the manifest. Tree and stacked formats must carry
``verification_samples`` (feature vectors with the probability the trained
model gave), and the server refuses the model unless it reproduces each one.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

from ..schema import FEATURE_NAMES, is_compatible

MANIFEST_FORMAT_VERSION = 1
# Same values as char_model.FORMAT and CHAR_FEATURE; that module needs numpy, so it is imported only when a stacked model loads.
CHAR_STACK = "xgboost_char_stack"
CHAR_FEATURE = "char_model_score"
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
ARTIFACT_FORMATS = {"skops": ".skops", "phishguard_tree_json": ".json", "xgboost_json": ".json", CHAR_STACK: ".json"}
ALLOWED_ARTIFACT_SUFFIXES = tuple(sorted(set(ARTIFACT_FORMATS.values())))
SAMPLES_REQUIRED = ("phishguard_tree_json", "xgboost_json", CHAR_STACK)
MAX_VERIFICATION_SAMPLES = 500
VERIFICATION_TOLERANCE = 1e-6
_MODEL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
REQUIRED_METRICS = ("precision", "recall", "f1", "false_positive_rate")


class ArtifactError(ValueError):
    pass


@dataclass(frozen=True)
class ModelManifest:
    model_id: str
    model_version: str
    algorithm: str
    artifact_file: str
    artifact_sha256: str
    feature_schema_version: str
    feature_names: tuple[str, ...]
    training_date: str
    dataset_provenance: str
    metrics: dict[str, float]
    evaluation_methodology: str
    decision_threshold: float = 0.5
    artifact_format: str = "skops"
    verification_samples: tuple = ()
    recommended_thresholds: dict | None = None

    def metrics_valid(self) -> tuple[bool, str]:
        for key in REQUIRED_METRICS:
            value = self.metrics.get(key)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or math.isnan(value) or not 0 <= value <= 1:
                return False, f"metric '{key}' is missing or not a number between 0 and 1"
        if len(self.evaluation_methodology.strip()) < 20:
            return False, "evaluation_methodology must describe how the metrics were measured"
        if len(self.dataset_provenance.strip()) < 10:
            return False, "dataset_provenance must describe the training data"
        return True, "ok"

    def as_dict(self) -> dict:
        return {
            "model_id": self.model_id,
            "model_version": self.model_version,
            "algorithm": self.algorithm,
            "artifact_file": self.artifact_file,
            "artifact_sha256": self.artifact_sha256,
            "feature_schema_version": self.feature_schema_version,
            "feature_names": list(self.feature_names),
            "training_date": self.training_date,
            "dataset_provenance": self.dataset_provenance,
            "metrics": self.metrics,
            "evaluation_methodology": self.evaluation_methodology,
            "decision_threshold": self.decision_threshold,
            "artifact_format": self.artifact_format,
            "verification_samples": [dict(s) for s in self.verification_samples],
            "recommended_thresholds": self.recommended_thresholds,
        }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_child(base: Path, name: str) -> Path:
    if "/" in name or "\\" in name or name in ("", ".", ".."):
        raise ArtifactError("artifact file name must be a plain file name")
    candidate = base / name
    if candidate.is_symlink():
        raise ArtifactError("symbolic links are not allowed in the model directory")
    resolved = candidate.resolve()
    if resolved.parent != base.resolve():
        raise ArtifactError("artifact path escapes the model directory")
    return resolved


def model_dir(models_root: Path, model_id: str) -> Path:
    if not _MODEL_ID_RE.match(model_id):
        raise ArtifactError("invalid model id (use lower-case letters, digits, '.', '_' or '-')")
    root = models_root.resolve()
    d = root / model_id
    if d.is_symlink():
        raise ArtifactError("symbolic links are not allowed in the model directory")
    if d.resolve().parent != root:
        raise ArtifactError("model directory escapes the models root")
    return d


def read_manifest(directory: Path) -> ModelManifest:
    path = _safe_child(directory, "manifest.json")
    if not path.is_file():
        raise ArtifactError("manifest.json not found")
    try:
        raw = json.loads(path.read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ArtifactError(f"manifest.json is not valid JSON: {exc}") from exc
    if raw.get("format_version") != MANIFEST_FORMAT_VERSION:
        raise ArtifactError(f"unsupported manifest format_version (expected {MANIFEST_FORMAT_VERSION})")
    required = ["model_id", "model_version", "algorithm", "artifact_file", "artifact_sha256",
                "feature_schema_version", "feature_names", "training_date", "dataset_provenance",
                "metrics", "evaluation_methodology"]
    missing = [k for k in required if k not in raw]
    if missing:
        raise ArtifactError(f"manifest is missing fields: {', '.join(missing)}")
    artifact_file = str(raw["artifact_file"])
    fmt = raw.get("artifact_format")
    if fmt is None:
        if not artifact_file.endswith(".skops"):
            raise ArtifactError("only .skops or .json artifacts are accepted (pickle/joblib are refused); "
                                "a .json artifact needs artifact_format")
        fmt = "skops"
    if fmt not in ARTIFACT_FORMATS:
        raise ArtifactError(f"unsupported artifact_format {fmt!r} (supported: {', '.join(ARTIFACT_FORMATS)})")
    if not artifact_file.endswith(ARTIFACT_FORMATS[fmt]):
        raise ArtifactError(f"artifact_format {fmt} needs a {ARTIFACT_FORMATS[fmt]} artifact file "
                            "(pickle/joblib are refused)")
    samples = _parse_samples(raw.get("verification_samples"), len(raw["feature_names"]) if isinstance(raw.get("feature_names"), list) else len(FEATURE_NAMES))
    if fmt in SAMPLES_REQUIRED and not samples:
        raise ArtifactError(f"artifact_format {fmt} requires verification_samples")
    recommended = _parse_recommended(raw.get("recommended_thresholds"))
    if not re.fullmatch(r"[0-9a-f]{64}", str(raw["artifact_sha256"])):
        raise ArtifactError("artifact_sha256 must be a lower-case hex SHA-256 digest")
    if not isinstance(raw["metrics"], dict):
        raise ArtifactError("metrics must be an object")
    try:
        datetime.fromisoformat(str(raw["training_date"])) if "T" in str(raw["training_date"]) else date.fromisoformat(str(raw["training_date"]))
    except ValueError as exc:
        raise ArtifactError("training_date must be an ISO-8601 date") from exc
    threshold = float(raw.get("decision_threshold", 0.5))
    if not 0 < threshold < 1:
        raise ArtifactError("decision_threshold must be between 0 and 1")
    return ModelManifest(
        model_id=str(raw["model_id"]),
        model_version=str(raw["model_version"]),
        algorithm=str(raw["algorithm"]),
        artifact_file=str(raw["artifact_file"]),
        artifact_sha256=str(raw["artifact_sha256"]),
        feature_schema_version=str(raw["feature_schema_version"]),
        feature_names=tuple(raw["feature_names"]),
        training_date=str(raw["training_date"]),
        dataset_provenance=str(raw["dataset_provenance"]),
        metrics={k: v for k, v in raw["metrics"].items()},
        evaluation_methodology=str(raw["evaluation_methodology"]),
        decision_threshold=threshold,
        artifact_format=fmt,
        verification_samples=samples,
        recommended_thresholds=recommended,
    )


def _parse_samples(raw, n_features: int) -> tuple:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > MAX_VERIFICATION_SAMPLES:
        raise ArtifactError(f"verification_samples must be a list of at most {MAX_VERIFICATION_SAMPLES} items")
    out = []
    for i, item in enumerate(raw):
        feats = item.get("features") if isinstance(item, dict) else None
        prob = item.get("probability") if isinstance(item, dict) else None
        if (not isinstance(feats, list) or len(feats) != n_features
                or any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in feats)):
            raise ArtifactError(f"verification sample {i} must have {n_features} finite feature values")
        if isinstance(prob, bool) or not isinstance(prob, (int, float)) or not 0 <= prob <= 1:
            raise ArtifactError(f"verification sample {i} must have a probability between 0 and 1")
        out.append({"features": [float(v) for v in feats], "probability": float(prob)})
    return tuple(out)


def _parse_recommended(raw) -> dict | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ArtifactError("recommended_thresholds must be an object")
    try:
        sus, high = float(raw["suspicious"]), float(raw["high"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ArtifactError("recommended_thresholds needs numeric suspicious and high values (0-1)") from exc
    if not (0 < sus < high < 1):
        raise ArtifactError("recommended_thresholds must satisfy 0 < suspicious < high < 1")
    return {"suspicious": sus, "high": high, "selected_on": str(raw.get("selected_on", ""))[:200],
            "method": str(raw.get("method", ""))[:500]}


@dataclass(frozen=True)
class ValidationReport:
    ok: bool
    compatible: bool
    integrity_ok: bool
    metrics_ok: bool
    messages: tuple[str, ...]
    explanation_method: str = ""  # set when the model loaded


def validate_artifact(directory: Path, manifest: ModelManifest, *, load: bool = True) -> ValidationReport:
    messages: list[str] = []
    names = manifest.feature_names
    if manifest.artifact_format == CHAR_STACK and names[-1:] == (CHAR_FEATURE,):
        names = names[:-1]  # the schema covers the other 63; the loader checks the whole list
    compatible, msg = is_compatible(manifest.feature_schema_version, names)
    messages.append(f"schema: {msg}")
    metrics_ok, mmsg = manifest.metrics_valid()
    messages.append(f"metrics: {mmsg}")
    integrity_ok = False
    try:
        artifact = _safe_child(directory, manifest.artifact_file)
        if not artifact.is_file():
            raise ArtifactError("artifact file not found")
        if artifact.stat().st_size > MAX_ARTIFACT_BYTES:
            raise ArtifactError("artifact is larger than the allowed maximum")
        integrity_ok = sha256_file(artifact) == manifest.artifact_sha256
        messages.append("integrity: SHA-256 matches" if integrity_ok else "integrity: SHA-256 mismatch")
    except ArtifactError as exc:
        messages.append(f"integrity: {exc}")
    load_ok = True
    explanation_method = ""
    if load and integrity_ok and compatible:
        try:
            engine = load_model(directory, manifest)
            explanation_method = engine.explanation_method
            messages.append(_LOAD_MESSAGES[manifest.artifact_format])
            if manifest.verification_samples:
                worst = verify_samples(engine, manifest)
                messages.append(f"verification: {len(manifest.verification_samples)} samples reproduced "
                                f"(largest difference {worst:.1e})")
        except ArtifactError as exc:
            load_ok = False
            messages.append(f"load: {exc}")
    return ValidationReport(
        ok=compatible and integrity_ok and load_ok,
        compatible=compatible,
        integrity_ok=integrity_ok,
        metrics_ok=metrics_ok,
        messages=tuple(messages),
        explanation_method=explanation_method if load_ok else "",
    )


_LOAD_MESSAGES = {
    "skops": "load: model loaded with trusted types only",
    "phishguard_tree_json": "load: tree model read as data (no code loaded)",
    "xgboost_json": "load: XGBoost JSON model checked and loaded",
    CHAR_STACK: "load: XGBoost model and character model checked and loaded",
}


def verify_samples(engine, manifest: ModelManifest) -> float:
    """Recompute every verification sample; raise on any difference."""
    worst = 0.0
    for i, sample in enumerate(manifest.verification_samples):
        try:
            got = engine.predict_proba(list(sample["features"]))
        except Exception as exc:  # noqa: BLE001
            raise ArtifactError(f"verification sample {i} could not be scored: {exc}") from exc
        diff = abs(got - sample["probability"])
        worst = max(worst, diff)
        if not diff <= VERIFICATION_TOLERANCE:
            raise ArtifactError(f"verification sample {i}: server computed {got:.6f}, manifest says "
                                f"{sample['probability']:.6f}; the model does not behave as trained")
    return worst


def load_model(directory: Path, manifest: ModelManifest):
    """Integrity-checks the artifact and returns its engine (see model_engines.py)."""
    try:
        engine = _load_engine(directory, manifest)
    except ValueError as exc:
        raise ArtifactError(str(exc)) from exc
    if tuple(engine.feature_names) != tuple(manifest.feature_names):
        raise ArtifactError("the model's own feature list differs from the manifest's feature_names")
    return engine


def _load_engine(directory: Path, manifest: ModelManifest):
    from .model_engines import SkopsEngine, TreeJsonEngine, XGBoostCharEngine, XGBoostEngine

    if manifest.artifact_format == "skops":
        return SkopsEngine(load_skops_model(directory, manifest))
    artifact = _safe_child(directory, manifest.artifact_file)
    if artifact.stat().st_size > MAX_ARTIFACT_BYTES:
        raise ArtifactError("artifact is larger than the allowed maximum")
    # Hash and parse the same bytes, so the file cannot change in between.
    data = artifact.read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest.artifact_sha256:
        raise ArtifactError("artifact SHA-256 does not match manifest")
    if manifest.artifact_format == "phishguard_tree_json":
        from .tree_ensemble import TreeEnsembleModel, TreeFormatError

        try:
            return TreeJsonEngine(TreeEnsembleModel.from_bytes(data))
        except TreeFormatError as exc:
            raise ArtifactError(str(exc)) from exc
    from .xgboost_model import XGBoostFormatError, XGBoostModel

    if manifest.artifact_format == CHAR_STACK:
        from .char_model import CharModelError, read_bundle

        try:
            xgboost_json, cnn = read_bundle(json.loads(data.decode("utf-8")))
            return XGBoostCharEngine(XGBoostModel.from_bytes(xgboost_json, CHAR_FEATURE), cnn)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ArtifactError(f"stacked model file is not valid JSON: {exc}") from exc
        except (XGBoostFormatError, CharModelError) as exc:
            raise ArtifactError(str(exc)) from exc
    try:
        return XGBoostEngine(XGBoostModel.from_bytes(data))
    except XGBoostFormatError as exc:
        raise ArtifactError(str(exc)) from exc


def load_skops_model(directory: Path, manifest: ModelManifest):
    try:
        from skops.io import get_untrusted_types, load
    except ImportError as exc:  # pragma: no cover - depends on optional extras
        raise ArtifactError("skops is not installed; install phishguard-detection[ml]") from exc
    artifact = _safe_child(directory, manifest.artifact_file)
    if sha256_file(artifact) != manifest.artifact_sha256:
        raise ArtifactError("artifact SHA-256 does not match manifest")
    try:
        untrusted = get_untrusted_types(file=str(artifact))
    except Exception as exc:  # noqa: BLE001 - malformed archives raise many types
        raise ArtifactError(f"artifact could not be inspected: {exc}") from exc
    if untrusted:
        raise ArtifactError(f"artifact contains types that are not trusted: {', '.join(sorted(untrusted)[:5])}")
    try:
        model = load(str(artifact), trusted=[])
    except Exception as exc:  # noqa: BLE001
        raise ArtifactError(f"artifact could not be loaded: {exc}") from exc
    if not hasattr(model, "predict_proba"):
        raise ArtifactError("model must implement predict_proba")
    n_features = getattr(model, "n_features_in_", None)
    if n_features is not None and int(n_features) != len(manifest.feature_names):
        raise ArtifactError(f"model expects {n_features} features, its manifest lists {len(manifest.feature_names)}")
    classes = list(getattr(model, "classes_", []))
    if 1 not in classes:
        raise ArtifactError("model classes must include 1 (phishing)")
    return model
