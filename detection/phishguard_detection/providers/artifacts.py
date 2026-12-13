"""Controlled model artifact loading.

Artifacts live in a server-controlled directory, one sub-directory per model:

    <models_dir>/<model_id>/manifest.json
    <models_dir>/<model_id>/model.skops

Only the skops format is accepted. Pickle and joblib files are refused, the
artifact's SHA-256 must match the manifest, and skops loading is restricted to
the types skops trusts by default (scikit-learn estimators and numpy/scipy
containers). Any type outside that set makes loading fail.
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
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
ALLOWED_ARTIFACT_SUFFIXES = (".skops",)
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
    if not str(raw["artifact_file"]).endswith(ALLOWED_ARTIFACT_SUFFIXES):
        raise ArtifactError("only .skops artifacts are accepted (pickle/joblib are refused)")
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
    )


@dataclass(frozen=True)
class ValidationReport:
    ok: bool
    compatible: bool
    integrity_ok: bool
    metrics_ok: bool
    messages: tuple[str, ...]


def validate_artifact(directory: Path, manifest: ModelManifest, *, load: bool = True) -> ValidationReport:
    messages: list[str] = []
    compatible, msg = is_compatible(manifest.feature_schema_version, manifest.feature_names)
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
    if load and integrity_ok and compatible:
        try:
            load_skops_model(directory, manifest)
            messages.append("load: model loaded with trusted types only")
        except ArtifactError as exc:
            load_ok = False
            messages.append(f"load: {exc}")
    return ValidationReport(
        ok=compatible and integrity_ok and load_ok,
        compatible=compatible,
        integrity_ok=integrity_ok,
        metrics_ok=metrics_ok,
        messages=tuple(messages),
    )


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
    if n_features is not None and int(n_features) != len(FEATURE_NAMES):
        raise ArtifactError(f"model expects {n_features} features, schema has {len(FEATURE_NAMES)}")
    classes = list(getattr(model, "classes_", []))
    if 1 not in classes:
        raise ArtifactError("model classes must include 1 (phishing)")
    return model
