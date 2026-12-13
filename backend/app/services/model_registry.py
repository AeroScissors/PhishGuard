"""Model registry: registration, validation, activation and rollback.

Activation rules:
* the artifact must pass integrity, compatibility and safe-loading checks;
* the manifest must contain valid evaluation metrics and methodology;
* an administrator must explicitly confirm the activation.
Metrics come from the training run that produced the artifact (held-out
measurements written to its manifest); the registry never invents them.
"""

from __future__ import annotations

import logging
import threading

from sqlalchemy import select
from sqlalchemy.orm import Session

from phishguard_detection.providers import HeuristicDetectionProvider, MockDetectionProvider
from phishguard_detection.providers.artifacts import ArtifactError, model_dir, read_manifest, validate_artifact
from phishguard_detection.providers.base import DetectionProvider
from phishguard_detection.schema import FEATURE_SCHEMA_VERSION

from ..config import get_settings
from ..errors import APIError
from ..models import ModelVersion, utcnow
from ..redis_client import get_redis

log = logging.getLogger("phishguard.models")

NOT_TRAINED_STATUS = "Not trained — heuristic protection active."


def scan_and_register(db: Session) -> list[dict]:
    """Discover model directories under the models root and register new ones."""
    root = get_settings().models_dir
    results = []
    if not root.is_dir():
        return [{"model_id": None, "ok": False, "messages": [f"models directory {root} does not exist"]}]
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.is_symlink():
            continue
        results.append(register_model(db, child.name))
    return results


def register_model(db: Session, model_id: str) -> dict:
    try:
        directory = model_dir(get_settings().models_dir, model_id)
        manifest = read_manifest(directory)
        if manifest.model_id != model_id:
            raise ArtifactError("manifest model_id must equal the directory name")
        report = validate_artifact(directory, manifest)
    except ArtifactError as exc:
        return {"model_id": model_id, "ok": False, "messages": [str(exc)]}
    row = db.get(ModelVersion, model_id)
    if row is not None and row.artifact_sha256 != manifest.artifact_sha256:
        if row.status == "active":
            return {"model_id": model_id, "ok": False,
                    "messages": ["an active model's artifact changed on disk; deactivate it before re-registering"]}
    if row is None:
        row = ModelVersion(id=model_id)
        db.add(row)
    row.model_version = manifest.model_version
    row.algorithm = manifest.algorithm[:120]
    row.artifact_sha256 = manifest.artifact_sha256
    row.feature_schema_version = manifest.feature_schema_version
    row.training_date = manifest.training_date
    row.dataset_provenance = manifest.dataset_provenance
    row.metrics = manifest.metrics
    row.evaluation_methodology = manifest.evaluation_methodology
    row.decision_threshold = manifest.decision_threshold
    row.artifact_format = manifest.artifact_format
    row.explanation_method = report.explanation_method
    row.recommended_thresholds = dict(manifest.recommended_thresholds) if manifest.recommended_thresholds else None
    row.compatible = report.compatible
    row.metrics_valid = report.metrics_ok
    row.validation_messages = list(report.messages)
    if row.status != "active":
        row.status = "registered" if report.ok else "invalid"
    db.flush()
    return {"model_id": model_id, "ok": report.ok, "messages": list(report.messages)}


def model_as_dict(row: ModelVersion) -> dict:
    return {
        "id": row.id,
        "model_version": row.model_version,
        "algorithm": row.algorithm,
        "artifact_sha256": row.artifact_sha256,
        "feature_schema_version": row.feature_schema_version,
        "server_feature_schema_version": FEATURE_SCHEMA_VERSION,
        "training_date": row.training_date,
        "dataset_provenance": row.dataset_provenance,
        "metrics": row.metrics,
        "metrics_source": "held-out metrics from the training run, as written in the model manifest",
        "evaluation_methodology": row.evaluation_methodology,
        "decision_threshold": row.decision_threshold,
        "artifact_format": row.artifact_format,
        "explanation_method": row.explanation_method,
        # Picked by the trainer on validation data. Not applied: admins set thresholds in Settings.
        "recommended_thresholds": row.recommended_thresholds,
        "status": row.status,
        "compatible": row.compatible,
        "metrics_valid": row.metrics_valid,
        "validation_messages": row.validation_messages,
        "registered_at": row.registered_at,
        "activated_at": row.activated_at,
        "previous_active_id": row.previous_active_id,
        "can_activate": row.status in ("registered", "inactive") and row.compatible and row.metrics_valid,
    }


def active_model(db: Session) -> ModelVersion | None:
    return db.execute(select(ModelVersion).where(ModelVersion.status == "active")).scalars().first()


def activate(db: Session, model_id: str, user_id: str, *, confirm: bool) -> ModelVersion:
    if not confirm:
        raise APIError(400, "confirmation_required", "Activation requires explicit confirmation (confirm=true).")
    row = db.get(ModelVersion, model_id)
    if row is None:
        raise APIError(404, "not_found", "Model not found.")
    if row.status == "active":
        raise APIError(409, "already_active", "This model is already active.")
    # Re-validate from disk at activation time (artifact may have changed).
    result = register_model(db, model_id)
    if not result["ok"]:
        raise APIError(422, "model_invalid", "The model failed validation.", {"messages": result["messages"]})
    if not row.metrics_valid:
        raise APIError(422, "metrics_required", "The model cannot be activated without valid evaluation metrics and methodology.")
    current = active_model(db)
    if current is not None:
        current.status = "inactive"
        row.previous_active_id = current.id
    else:
        row.previous_active_id = None
    row.status = "active"
    row.activated_at = utcnow()
    row.activated_by = user_id
    db.flush()
    provider_manager.invalidate()
    return row


def rollback(db: Session, model_id: str, user_id: str) -> dict:
    row = db.get(ModelVersion, model_id)
    if row is None or row.status != "active":
        raise APIError(409, "not_active", "Only the active model can be rolled back.")
    previous = db.get(ModelVersion, row.previous_active_id) if row.previous_active_id else None
    row.status = "inactive"
    if previous is not None and previous.compatible and previous.metrics_valid:
        check = register_model(db, previous.id)
        if check["ok"]:
            previous.status = "active"
            previous.activated_at = utcnow()
            previous.activated_by = user_id
            db.flush()
            provider_manager.invalidate()
            return {"rolled_back_to": previous.id, "detection_mode": "trained_model"}
    db.flush()
    provider_manager.invalidate()
    return {"rolled_back_to": None, "detection_mode": "heuristic"}


def deactivate_all(db: Session) -> None:
    for row in db.execute(select(ModelVersion).where(ModelVersion.status == "active")).scalars():
        row.status = "inactive"
    db.flush()
    provider_manager.invalidate()


class ProviderManager:
    """Holds the provider used for detection in this process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._gen = -1
        self._provider: DetectionProvider = HeuristicDetectionProvider()
        self._active_id: str | None = None
        self._load_error: str = ""
        self._override: DetectionProvider | None = None

    def set_test_override(self, provider: DetectionProvider | None) -> None:
        """Only usable when the mock provider is explicitly allowed (tests)."""
        if provider is not None and isinstance(provider, MockDetectionProvider) and not get_settings().mock_allowed:
            raise RuntimeError("mock provider is not allowed in this environment")
        self._override = provider

    def invalidate(self) -> None:
        get_redis().bump_generation("model")
        get_redis().bump_generation("verdicts")
        with self._lock:
            self._gen = -1

    def current(self, db: Session) -> DetectionProvider:
        if self._override is not None:
            return self._override
        gen = get_redis().generation("model")
        with self._lock:
            if gen == self._gen:
                return self._provider
        row = active_model(db)
        provider: DetectionProvider = HeuristicDetectionProvider()
        error = ""
        active_id = None
        if row is not None:
            try:
                from phishguard_detection.providers.sklearn_provider import SklearnDetectionProvider

                provider = SklearnDetectionProvider.from_directory(model_dir(get_settings().models_dir, row.id))
                active_id = row.id
            except (ArtifactError, ImportError) as exc:
                error = f"Active model {row.id} failed to load ({exc}); heuristic protection active."
                log.error(error)
        with self._lock:
            self._gen, self._provider, self._active_id, self._load_error = gen, provider, active_id, error
        return provider

    def status(self, db: Session) -> dict:
        provider = self.current(db)
        mode = provider.mode.value
        if mode == "heuristic":
            text = self._load_error or NOT_TRAINED_STATUS
        elif mode == "test_mock":
            text = "TEST MODE — mock predictions (never used in production)."
        else:
            text = f"Trained model active: {provider.version}"
        return {"detection_mode": mode, "provider_version": provider.version, "active_model_id": self._active_id,
                "status_text": text, "load_error": self._load_error}


provider_manager = ProviderManager()
