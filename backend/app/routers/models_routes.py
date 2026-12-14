"""Model registry and retraining endpoints.

The web service never trains a model. Training runs from the operator
command `phishguard retrain` (or an external pipeline such as the ML training
kit); either way a model reaches the registry with a manifest of held-out
metrics, and only an administrator's explicit, audited confirmation activates
it.
"""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from phishguard_detection.schema import FEATURE_SCHEMA_VERSION, schema_as_dict

from ..audit import audit
from ..db import get_db
from ..deps import AdminContext, require_admin, require_analyst, require_viewer
from ..errors import APIError
from ..config import get_settings
from ..models import ModelVersion, RetrainingJob, Verdict, utcnow
from ..schemas import EnforcementUpdate, ModelActivate, RetrainingCreate
from ..services import dataset_export
from ..services.settings_service import (
    ENFORCEMENT_LABELS,
    ThresholdSettings,
    get_runtime_settings,
    save_runtime_settings,
)
from ..services.model_registry import (
    NOT_TRAINED_STATUS,
    activate,
    deactivate_all,
    active_model,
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
    rs = get_runtime_settings(db)
    row.previous_model_thresholds = rs.model_thresholds.model_dump()
    update: dict = {"model_enforcement": body.enforcement}
    details["model_enforcement"] = {"from": rs.model_enforcement, "to": body.enforcement}
    if body.apply_recommended_thresholds:
        new = ThresholdSettings(suspicious=round(float(rec["suspicious"]) * 100, 2), high=round(float(rec["high"]) * 100, 2))
        details["model_thresholds"] = {"from": rs.model_thresholds.model_dump(), "to": new.model_dump()}
        update["model_thresholds"] = new
    save_runtime_settings(db, rs.model_copy(update=update), ctx.user.id)
    audit(db, action="model.activated", target_type="model", target_id=row.id, details=details, **_actor(ctx))
    db.commit()
    provider_manager.invalidate()
    return {"model": model_as_dict(row), "status": provider_manager.status(db)}


@router.post("/models/{model_id}/rollback", tags=["models"])
def rollback_model(model_id: str, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    row = db.get(ModelVersion, model_id)
    saved = row.previous_model_thresholds if row is not None else None
    result = rollback(db, model_id, ctx.user.id)
    _reset_enforcement(db, ctx, result)
    _restore_thresholds(db, ctx, saved, result)
    audit(db, action="model.rolled_back", target_type="model", target_id=model_id, details=result, **_actor(ctx))
    db.commit()
    provider_manager.invalidate()
    return {**result, "status": provider_manager.status(db)}


@router.post("/models/deactivate", tags=["models"])
def deactivate_models(ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    deactivate_all(db)
    details: dict = {}
    _reset_enforcement(db, ctx, details)
    audit(db, action="model.deactivated_all", target_type="model", details=details, **_actor(ctx))
    db.commit()
    provider_manager.invalidate()
    return {"status": provider_manager.status(db)}


def _restore_thresholds(db: Session, ctx: AdminContext, saved: dict | None, details: dict) -> None:
    """Put back the trained-model thresholds that were in effect before the rolled-back model."""
    if not saved:
        return
    rs = get_runtime_settings(db)
    try:
        old = ThresholdSettings(**saved)
    except ValueError:
        return
    if old != rs.model_thresholds:
        details["model_thresholds"] = {"from": rs.model_thresholds.model_dump(), "to": old.model_dump()}
        save_runtime_settings(db, rs.model_copy(update={"model_thresholds": old}), ctx.user.id)


def _reset_enforcement(db: Session, ctx: AdminContext, details: dict) -> None:
    """After a rollback or deactivation the next model starts in monitoring mode."""
    rs = get_runtime_settings(db)
    if rs.model_enforcement != "monitor":
        details["model_enforcement"] = {"from": rs.model_enforcement, "to": "monitor"}
        save_runtime_settings(db, rs.model_copy(update={"model_enforcement": "monitor"}), ctx.user.id)


def _enforcement_status(db: Session) -> dict:
    rs = get_runtime_settings(db)
    status = provider_manager.status(db)
    applies = status["detection_mode"] == "trained_model"
    return {"mode": rs.model_enforcement, "label": ENFORCEMENT_LABELS[rs.model_enforcement],
            "applies": applies, "model_thresholds": rs.model_thresholds.model_dump(),
            "actions": rs.actions.model_dump()}


@router.get("/models/enforcement", tags=["models"])
def get_enforcement(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    return _enforcement_status(db)


@router.post("/models/enforcement", tags=["models"])
def set_enforcement(body: EnforcementUpdate, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    rs = get_runtime_settings(db)
    if body.mode == "enforce":
        if active_model(db) is None:
            raise APIError(409, "no_active_model", "Activate a trained model before turning on full enforcement.")
        if not body.confirm:
            raise APIError(400, "confirmation_required",
                           "Full enforcement lets the trained model block links. Confirm it explicitly (confirm=true).")
    if rs.model_enforcement != body.mode:
        save_runtime_settings(db, rs.model_copy(update={"model_enforcement": body.mode}), ctx.user.id)
        audit(db, action="model.enforcement_changed", target_type="settings", target_id="model_enforcement",
              details={"from": rs.model_enforcement, "to": body.mode, "reason": body.reason}, **_actor(ctx))
        db.commit()
    return _enforcement_status(db)


@router.get("/models/onboarding", tags=["models"])
def onboarding(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    """Everything the console's set-up guide needs to review the recommended model."""
    rec_id = get_settings().recommended_model_id
    row = db.get(ModelVersion, rec_id) if rec_id else None
    active = active_model(db)
    rec = (row.recommended_thresholds or {}) if row is not None else {}
    thresholds = ({"suspicious": round(float(rec["suspicious"]) * 100, 2), "high": round(float(rec["high"]) * 100, 2)}
                  if "suspicious" in rec and "high" in rec else None)
    state = ("not_registered" if row is None else "active" if row.status == "active"
             else "other_model_active" if active is not None else
             "ready" if model_as_dict(row)["can_activate"] else "not_activatable")
    return {
        "recommended_model_id": rec_id,
        "state": state,
        "model": model_as_dict(row) if row is not None else None,
        "suggested_thresholds": thresholds,
        "active_model_id": active.id if active is not None else None,
        "enforcement": _enforcement_status(db),
        "modes": [{"id": k, "label": v, "available_at_activation": k != "enforce"} for k, v in ENFORCEMENT_LABELS.items()],
    }


@router.get("/models/monitoring", tags=["models"])
def monitoring_summary(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db),
                       days: int = Query(7, ge=1, le=90)) -> dict:
    """What the trained model decided, or would have decided, on recent real traffic."""
    since = utcnow() - timedelta(days=days)
    base = select(Verdict).where(Verdict.created_at >= since, Verdict.enforcement_mode != "")
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    by_mode = dict(db.execute(select(Verdict.enforcement_mode, func.count()).where(
        Verdict.created_at >= since, Verdict.enforcement_mode != "").group_by(Verdict.enforcement_mode)).all())
    monitored = db.execute(base.where(Verdict.enforcement_mode == "monitor", Verdict.shadow.isnot(None))
                           .order_by(Verdict.created_at.desc()).limit(5000)).scalars().all()
    model_levels = {"low": 0, "suspicious": 0, "high": 0, "unknown": 0}
    would = {"allow": 0, "warn": 0, "block": 0}
    agree = disagree_more = disagree_less = 0
    flagged_domains: dict[str, int] = {}
    examples = []
    order = {"low": 0, "unknown": 1, "suspicious": 1, "high": 2}
    for v in monitored:
        s = v.shadow or {}
        lvl = s.get("risk_level", "unknown")
        model_levels[lvl] = model_levels.get(lvl, 0) + 1
        wa = s.get("would_action")
        if wa in would:
            would[wa] += 1
        if v.decision_source not in ("heuristic",):
            continue  # lists and threat feeds decided; the model's view did not matter
        a, b = order.get(lvl, 1), order.get(v.risk_level, 1)
        if a == b:
            agree += 1
        elif a > b:
            disagree_more += 1
            if v.registrable_domain:
                flagged_domains[v.registrable_domain] = flagged_domains.get(v.registrable_domain, 0) + 1
            if len(examples) < 20:
                examples.append({"verdict_id": v.id, "created_at": v.created_at, "url": v.url_sanitized,
                                 "heuristic_risk": v.risk_level, "model_risk": lvl,
                                 "model_score": s.get("risk_score"), "would_action": wa})
        else:
            disagree_less += 1
    capped = db.execute(select(func.count()).select_from(
        base.where(Verdict.action_capped.is_(True)).subquery())).scalar_one()
    return {
        "days": days,
        "since": since,
        "checks_with_trained_model": total,
        "by_enforcement_mode": by_mode,
        "monitoring": {
            "checks": len(monitored),
            "model_risk_levels": model_levels,
            "model_would_action": would,
            "heuristic_decided": agree + disagree_more + disagree_less,
            "agree": agree,
            "model_stricter": disagree_more,
            "model_less_strict": disagree_less,
            "model_stricter_top_domains": sorted(flagged_domains.items(), key=lambda kv: -kv[1])[:10],
            "model_stricter_examples": examples,
        },
        "warnings_only_blocks_downgraded": capped,
        "note": ("Counts come from checks recorded on this server. A link the model flags is not proof of "
                 "phishing: review the examples, and report or allow-list sites your staff use."),
    }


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
