"""Models shipped with the product.

The backend image carries the reviewed model directories from the repository's
`models/` folder (read-only, at PHISHGUARD_BUNDLED_MODELS_DIR). At start-up each
one is checked with the same validation as any other artifact (manifest,
SHA-256, feature schema, skops trusted types), copied into the writable models
directory if it is not already there, and registered.

On a fresh install the recommended model is turned on in warnings-only mode
(see activate_on_first_install): it decides and explains every link, but it
never blocks on its own. Letting the model block, or going back to the rules,
is an explicit, audited administrator action. A model directory that already
exists with a different artifact is left untouched, so an operator's own files
are never overwritten.
"""

from __future__ import annotations

import logging
import shutil
import tempfile
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from phishguard_detection.providers.artifacts import ArtifactError, model_dir, read_manifest, validate_artifact

from ..audit import audit
from ..config import get_settings
from ..models import AuditLog, ModelVersion
from .model_registry import activate, register_model
from .settings_service import ThresholdSettings, get_runtime_settings, save_runtime_settings

log = logging.getLogger("phishguard.models")

# Where a fresh install starts warning (0 to 100). The manifest's 88.10 also warns on some bank
# sign-in, shared-document and .net home pages; see docs/MODEL_CARD.md for both sets of results.
INSTALL_WARN_AT = {"xgb-multisource-v1": 98.0}


def install_bundled_models(db: Session) -> list[dict]:
    settings = get_settings()
    source_root = settings.bundled_models_dir
    if source_root is None or not source_root.is_dir():
        return []
    results = []
    for src in sorted(source_root.iterdir()):
        if not src.is_dir() or src.is_symlink() or src.name.startswith("."):
            continue
        results.append(_install_one(db, src, settings.models_dir))
    return results


def activate_on_first_install(db: Session, results: list[dict]) -> str | None:
    """Turn the recommended model on in warnings-only mode, on a fresh install only.

    Fresh means this start-up copied the model in and no model was ever activated,
    so an administrator's own choice, including going back to the rules, is never undone.
    """
    settings = get_settings()
    model_id = settings.recommended_model_id
    copied_now = any(r.get("model_id") == model_id and r.get("ok") and r.get("installed") for r in results)
    if not settings.activate_bundled_model or not copied_now:
        return None
    if db.execute(select(AuditLog.id).where(AuditLog.action == "model.activated").limit(1)).first() is not None:
        return None
    row = db.get(ModelVersion, model_id)
    if row is None or not row.metrics_valid or row.status == "active":
        return None
    activate(db, model_id, None, confirm=True)
    rs = get_runtime_settings(db)
    row.previous_model_thresholds = rs.model_thresholds.model_dump()
    update: dict = {"model_enforcement": "warn_only"}
    details: dict = {"reason": "Turned on at installation in warnings-only mode; the model can warn but never blocks.",
                     "model_enforcement": {"from": rs.model_enforcement, "to": "warn_only"}}
    rec = row.recommended_thresholds or {}
    if "suspicious" in rec and "high" in rec:
        new = ThresholdSettings(suspicious=INSTALL_WARN_AT.get(model_id, round(float(rec["suspicious"]) * 100, 2)),
                                high=round(float(rec["high"]) * 100, 2))
        details["model_thresholds"] = {"from": rs.model_thresholds.model_dump(), "to": new.model_dump()}
        update["model_thresholds"] = new
    save_runtime_settings(db, rs.model_copy(update=update), None)
    audit(db, actor_type="system", actor_id=None, actor_label="setup", action="model.activated",
          target_type="model", target_id=model_id, details=details)
    return model_id


def _install_one(db: Session, src: Path, models_root: Path) -> dict:
    name = src.name
    try:
        manifest = read_manifest(src)
        if manifest.model_id != name:
            raise ArtifactError("manifest model_id must equal the directory name")
        report = validate_artifact(src, manifest)
        if not report.ok:
            raise ArtifactError("; ".join(report.messages))
        target = model_dir(models_root, name)
        if target.exists():
            existing = read_manifest(target)
            if existing.artifact_sha256 != manifest.artifact_sha256:
                return {"model_id": name, "ok": False, "installed": False,
                        "messages": ["a different model with this id is already in the models directory; left unchanged"]}
            action = "already_installed"
        else:
            models_root.mkdir(parents=True, exist_ok=True)
            staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=models_root))
            try:
                for item in (manifest.artifact_file, "manifest.json", "metrics.json"):
                    path = src / item
                    if path.is_file() and not path.is_symlink():
                        shutil.copyfile(path, staging / item)
                copied = validate_artifact(staging, read_manifest(staging))
                if not copied.ok:
                    raise ArtifactError("; ".join(copied.messages))
                staging.rename(target)
            finally:
                if staging.exists():
                    shutil.rmtree(staging, ignore_errors=True)
            action = "installed"
    except (ArtifactError, OSError) as exc:
        log.error("bundled model %s was not installed: %s", name, exc)
        return {"model_id": name, "ok": False, "installed": False, "messages": [str(exc)]}
    registered = register_model(db, name)
    return {"model_id": name, "ok": registered["ok"], "installed": action == "installed", "action": action,
            "messages": registered["messages"]}
