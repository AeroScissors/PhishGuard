"""Model registry and retraining endpoints.

The web service never trains a model. Training runs from the operator
command `phishguard retrain` (or an external pipeline such as the ML training
kit); either way a model reaches the registry with a manifest of held-out
metrics, and only an administrator's explicit, audited confirmation activates
it.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from phishguard_detection.schema import FEATURE_SCHEMA_VERSION, schema_as_dict

from ..audit import audit
from ..db import get_db
from ..deps import AdminContext, require_admin, require_analyst, require_viewer
from ..errors import APIError
from ..models import ModelVersion, RetrainingJob
from ..schemas import ModelActivate, RetrainingCreate
from ..services import dataset_export
from ..services.settings_service import ThresholdSettings, get_runtime_settings, save_runtime_settings
from ..services.model_registry import (
    NOT_TRAINED_STATUS,
    activate,
    deactivate_all,
    model_as_dict,
    provider_manager,
    rollback,
    scan_and_register,
)

router = APIRouter(prefix="/api/v1")


def _actor(ctx: AdminContext) -> dict:
    return {"actor_type": "user", "actor_id": ctx.user.id, "actor_label": ctx.user.email, "ip": ctx.ip}


@router.get("/models", tags=["models"])
def list_models(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    rows = db.execute(select(ModelVersion).order_by(ModelVersion.registered_at.desc())).scalars().all()
    status = provider_manager.status(db)
    return {
        "items": [model_as_dict(r) for r in rows],
        "status": status,
        "not_trained_status": NOT_TRAINED_STATUS,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "empty_state": None if rows else (
            "No trained model has been registered. Detection uses the rule-based heuristic engine. "
            "See docs/ML_TRAINING_HANDOVER.md for how to supply a model."),
    }


@router.get("/models/status", tags=["models"])
def model_status(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    return provider_manager.status(db)


@router.get("/models/schema", tags=["models"])
def feature_schema(ctx: AdminContext = Depends(require_viewer)) -> dict:
    return schema_as_dict()


@router.post("/models/scan", tags=["models"])
def scan_models(ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    results = scan_and_register(db)
    audit(db, action="model.scan", target_type="model", details={"results": [
        {"model_id": r.get("model_id"), "ok": r.get("ok")} for r in results]}, **_actor(ctx))
    db.commit()
    return {"results": results}


@router.post("/models/{model_id}/activate", tags=["models"])
def activate_model(model_id: str, body: ModelActivate, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    rec = None
    if body.apply_recommended_thresholds:
        target = db.get(ModelVersion, model_id)
        rec = (target.recommended_thresholds if target is not None else None) or {}
        if body.confirm and target is not None and not ("suspicious" in rec and "high" in rec):
            raise APIError(422, "no_recommended_thresholds", "This model's manifest recommends no thresholds.")
    row = activate(db, model_id, ctx.user.id, confirm=body.confirm)
    details = {"reason": body.reason, "previous_active_id": row.previous_active_id}
    if body.apply_recommended_thresholds:
        rs = get_runtime_settings(db)
        new = ThresholdSettings(suspicious=round(float(rec["suspicious"]) * 100, 2), high=round(float(rec["high"]) * 100, 2))
        details["model_thresholds"] = {"from": rs.model_thresholds.model_dump(), "to": new.model_dump()}
        save_runtime_settings(db, rs.model_copy(update={"model_thresholds": new}), ctx.user.id)
    audit(db, action="model.activated", target_type="model", target_id=row.id, details=details, **_actor(ctx))
    db.commit()
    provider_manager.invalidate()
    return {"model": model_as_dict(row), "status": provider_manager.status(db)}


@router.post("/models/{model_id}/rollback", tags=["models"])
def rollback_model(model_id: str, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    result = rollback(db, model_id, ctx.user.id)
    audit(db, action="model.rolled_back", target_type="model", target_id=model_id, details=result, **_actor(ctx))
    db.commit()
    provider_manager.invalidate()
    return {**result, "status": provider_manager.status(db)}


@router.post("/models/deactivate", tags=["models"])
def deactivate_models(ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    deactivate_all(db)
    audit(db, action="model.deactivated_all", target_type="model", **_actor(ctx))
    db.commit()
    provider_manager.invalidate()
    return {"status": provider_manager.status(db)}


# --------------------------------------------------------------- retraining --

def job_dict(j: RetrainingJob) -> dict:
    return {"id": j.id, "status": j.status, "params": j.params, "dataset_rows": j.dataset_rows,
            "label_counts": j.label_counts, "message": j.message, "created_at": j.created_at,
            "updated_at": j.updated_at, "dataset_available": bool(j.dataset_file)}


@router.get("/retraining", tags=["retraining"])
def list_jobs(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    rows = db.execute(select(RetrainingJob).order_by(RetrainingJob.created_at.desc()).limit(100)).scalars()
    return {"items": [job_dict(j) for j in rows], "training_configured": True,
            "training_status_text": "Built-in retraining available from the server command line",
            "retrain_command": dataset_export.RETRAIN_COMMAND,
            "eligible": dataset_export.eligible_counts(db)}


@router.post("/retraining", tags=["retraining"])
def create_job(body: RetrainingCreate, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    job = dataset_export.create_job(db, body.model_dump(), ctx.user.id)
    audit(db, action="retraining.requested", target_type="retraining_job", target_id=job.id,
          details={"rows": job.dataset_rows, "status": job.status}, **_actor(ctx))
    db.commit()
    return job_dict(job)


@router.get("/retraining/{job_id}", tags=["retraining"])
def get_job(job_id: str, ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    j = db.get(RetrainingJob, job_id)
    if j is None:
        raise APIError(404, "not_found", "Retraining job not found.")
    return job_dict(j)


@router.get("/retraining/{job_id}/dataset", tags=["retraining"])
def download_dataset(job_id: str, ctx: AdminContext = Depends(require_analyst), db: Session = Depends(get_db)):
    j = db.get(RetrainingJob, job_id)
    if j is None or not j.dataset_file:
        raise APIError(404, "not_found", "No dataset is available for this job.")
    path = dataset_export.safe_export_path(j.dataset_file)
    if path is None or not path.is_file():
        raise APIError(410, "dataset_missing", "The dataset file is no longer available.")
    audit(db, action="retraining.dataset_downloaded", target_type="retraining_job", target_id=j.id, **_actor(ctx))
    db.commit()
    return FileResponse(path, media_type="text/csv", filename=path.name)
