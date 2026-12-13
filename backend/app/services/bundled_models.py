"""Models shipped with the product.

The backend image carries the reviewed model directories from the repository's
`models/` folder (read-only, at PHISHGUARD_BUNDLED_MODELS_DIR). At start-up each
one is checked with the same validation as any other artifact (manifest,
SHA-256, feature schema, skops trusted types), copied into the writable models
directory if it is not already there, and registered.

A bundled model is never activated automatically: activation stays an explicit,
audited administrator action. A model directory that already exists with a
different artifact is left untouched, so an operator's own files are never
overwritten.
"""

from __future__ import annotations

import logging
import shutil
import tempfile
from pathlib import Path

from sqlalchemy.orm import Session

from phishguard_detection.providers.artifacts import ArtifactError, model_dir, read_manifest, validate_artifact

from ..config import get_settings
from .model_registry import register_model

log = logging.getLogger("phishguard.models")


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
