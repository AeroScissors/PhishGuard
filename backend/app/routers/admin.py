from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from phishguard_detection import FEATURE_SCHEMA_VERSION
from phishguard_detection.schema import schema_as_dict

from ..audit import audit
from ..config import get_settings
from ..db import get_db
from ..deps import AdminContext, rate_limit, require_admin, require_analyst, require_viewer
from ..errors import APIError
from ..models import (
    AuditLog,
    Device,
    EnrollmentCode,
    Feedback,
    ListEntry,
    ThreatFeed,
    User,
    Verdict,
    utcnow,
)
from ..redis_client import get_redis
from ..schemas import ConsoleCheckRequest, DeviceRename, EnrollmentCodeCreate, FeedbackReview, FeedCreate, FeedUpdate, ListEntryCreate
from ..security import keyed_hash, new_enrollment_code, normalise_enrollment_code
from ..services.checker import check_and_record
from ..services.model_registry import provider_manager
from ..services.policy import PRECEDENCE, PRECEDENCE_TEXT, find_conflicts, list_cache, normalise_rule_value
from ..services.settings_service import RuntimeSettings, get_runtime_settings, save_runtime_settings
from ..services.threat_intel import deactivate_feed_entries, feed_as_dict, sync_feed

router = APIRouter(prefix="/api/v1")

RISK_LEVELS = ("low", "suspicious", "high", "unknown")
ACTIONS = ("allow", "warn", "block")


def paginate(query, db: Session, page: int, page_size: int):
    total = db.execute(select(func.count()).select_from(query.order_by(None).subquery())).scalar_one()
    rows = db.execute(query.offset((page - 1) * page_size).limit(page_size)).scalars().all()
    return rows, {"total": total, "page": page, "page_size": page_size, "pages": (total + page_size - 1) // page_size}


def _actor(ctx: AdminContext) -> dict:
    return {"actor_type": "user", "actor_id": ctx.user.id, "actor_label": ctx.user.email, "ip": ctx.ip}


# ----------------------------------------------------------------- verdicts --

def verdict_dict(v: Verdict, device_names: dict[str, str] | None = None, full: bool = False) -> dict:
    d = {
        "id": v.id,
        "created_at": v.created_at,
        "url": v.url_sanitized,
        "hostname": v.hostname,
        "domain": v.registrable_domain,
        "risk_level": v.risk_level,
        "action": v.action,
        "decision_source": v.decision_source,
        "risk_score": v.risk_score,
        "score_type": v.score_type,
        "detection_mode": v.detection_mode,
        "summary": v.summary,
        "device_id": v.device_id,
        "device_name": (device_names or {}).get(v.device_id or "", None),
        "trigger": v.trigger,
        "cached": v.cached,
        "browser_mode": v.browser_mode,
        "user_proceeded": v.user_proceeded,
        "enforcement_mode": v.enforcement_mode or None,
        "action_capped": v.action_capped,
        "model_would": (v.shadow or {}).get("risk_level") if v.shadow else None,
        "top_reason": next((e.get("explanation") for e in (v.explanations or []) if e.get("contribution", 0) > 0), v.summary),
    }
    if full:
        d.update({
            "explanations": v.explanations,
            "features": v.features,
            "policy": v.policy,
            "threat_intel": v.threat_intel,
            "model_version": v.model_version,
            "feature_schema_version": v.feature_schema_version,
            "latency_ms": v.latency_ms,
            "shadow": v.shadow,
        })
    return d


def _device_names(db: Session, ids: set[str]) -> dict[str, str]:
    if not ids:
        return {}
    return {d.id: d.name for d in db.execute(select(Device).where(Device.id.in_(ids))).scalars()}


@router.get("/verdicts", tags=["verdicts"])
def list_verdicts(
    ctx: AdminContext = Depends(require_viewer),
    db: Session = Depends(get_db),
    page: int = Query(1, ge=1, le=100000),
    page_size: int = Query(25, ge=1, le=200),
    risk_level: str | None = Query(None, pattern="^(low|suspicious|high|unknown)$"),
    action: str | None = Query(None, pattern="^(allow|warn|block)$"),
    source: str | None = Query(None, max_length=32),
    device_id: str | None = Query(None, max_length=36),
    q: str | None = Query(None, max_length=200),
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    flagged_only: bool = False,
) -> dict:
    query = select(Verdict).order_by(Verdict.created_at.desc())
    if risk_level:
        query = query.where(Verdict.risk_level == risk_level)
    if action:
        query = query.where(Verdict.action == action)
    if source:
        query = query.where(Verdict.decision_source == source)
    if device_id:
        query = query.where(Verdict.device_id == device_id)
    if flagged_only:
        query = query.where(or_(Verdict.risk_level.in_(("suspicious", "high")), Verdict.action != "allow"))
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").lower() + "%"
        query = query.where(or_(func.lower(Verdict.hostname).like(like, escape="\\"), func.lower(Verdict.url_sanitized).like(like, escape="\\")))
    if date_from:
        query = query.where(Verdict.created_at >= date_from)
    if date_to:
        query = query.where(Verdict.created_at <= date_to)
    rows, meta = paginate(query, db, page, page_size)
    names = _device_names(db, {r.device_id for r in rows if r.device_id})
    return {"items": [verdict_dict(r, names) for r in rows], **meta}


@router.get("/verdicts/{verdict_id}", tags=["verdicts"])
def get_verdict(verdict_id: str, ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    v = db.get(Verdict, verdict_id)
    if v is None:
        raise APIError(404, "not_found", "Verdict not found.")
    names = _device_names(db, {v.device_id} if v.device_id else set())
    fb = db.execute(select(Feedback).where(Feedback.verdict_id == v.id)).scalars().all()
    d = verdict_dict(v, names, full=True)
    d["feedback"] = [feedback_dict(f) for f in fb]
    return d


@router.post("/check-url", tags=["verdicts"])
def console_check_url(body: ConsoleCheckRequest, ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    rate_limit(f"console-check:{ctx.user.id}", 30)
    # No device: the URL was checked from the console, not from a browser.
    return check_and_record(db, body.url, None, "manual")


# ---------------------------------------------------------------- analytics --

@router.get("/analytics", tags=["analytics"])
def analytics(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db), days: int = Query(14, ge=1, le=365)) -> dict:
    since = utcnow() - timedelta(days=days)
    base = Verdict.created_at >= since

    def count(*conds) -> int:
        return db.execute(select(func.count(Verdict.id)).where(base, *conds)).scalar_one()

    day = func.date_trunc("day", Verdict.created_at)
    series_rows = db.execute(
        select(day.label("day"),
               func.count(Verdict.id),
               func.count(Verdict.id).filter(Verdict.action == "block"),
               func.count(Verdict.id).filter(Verdict.action == "warn"),
               func.count(Verdict.id).filter(Verdict.risk_level == "suspicious"),
               func.count(Verdict.id).filter(Verdict.risk_level == "high"))
        .where(base).group_by(day).order_by(day)
    ).all()
    by_day = {r[0].date().isoformat(): r for r in series_rows}
    series = []
    for i in range(days - 1, -1, -1):
        d = (utcnow() - timedelta(days=i)).date().isoformat()
        r = by_day.get(d)
        series.append({"date": d, "checked": r[1] if r else 0, "blocked": r[2] if r else 0, "warned": r[3] if r else 0,
                       "suspicious": r[4] if r else 0, "high": r[5] if r else 0})

    flagged = or_(Verdict.risk_level.in_(("suspicious", "high")), Verdict.action != "allow")
    top = db.execute(
        select(Verdict.registrable_domain, func.count(Verdict.id).label("n"), func.max(Verdict.created_at))
        .where(base, flagged, Verdict.registrable_domain.is_not(None))
        .group_by(Verdict.registrable_domain).order_by(func.count(Verdict.id).desc()).limit(10)
    ).all()
    recent = db.execute(select(Verdict).where(base, flagged).order_by(Verdict.created_at.desc()).limit(10)).scalars().all()
    names = _device_names(db, {r.device_id for r in recent if r.device_id})
    feeds = [feed_as_dict(f) for f in db.execute(select(ThreatFeed).order_by(ThreatFeed.id)).scalars()]
    active_since = utcnow() - timedelta(hours=24)
    return {
        "window_days": days,
        "totals": {
            "checked": count(),
            "blocked": count(Verdict.action == "block"),
            "warned": count(Verdict.action == "warn"),
            "alert_only": count(Verdict.action.in_(("warn", "block")), Verdict.browser_mode == "alert_only"),
            "suspicious": count(Verdict.risk_level == "suspicious"),
            "high_risk": count(Verdict.risk_level == "high"),
            "unknown": count(Verdict.risk_level == "unknown"),
            "proceeded_after_warning": count(Verdict.user_proceeded.is_(True)),
            "active_devices_24h": db.execute(select(func.count(Device.id)).where(Device.status != "revoked", Device.last_seen_at >= active_since)).scalar_one(),
            "enrolled_devices": db.execute(select(func.count(Device.id)).where(Device.status != "revoked")).scalar_one(),
            "pending_feedback": db.execute(select(func.count(Feedback.id)).where(Feedback.status == "pending")).scalar_one(),
        },
        "series": series,
        "top_flagged_domains": [{"domain": d, "count": n, "last_seen": last} for d, n, last in top],
        "recent_detections": [verdict_dict(v, names) for v in recent],
        "threat_feeds": feeds,
        "detection": provider_manager.status(db),
        "health": {"database": True, "redis": get_redis().ping()},
    }


# ------------------------------------------------------------------ devices --

def device_dict(d: Device) -> dict:
    now = utcnow()
    if d.status == "revoked":
        conn = "revoked"
    elif d.last_seen_at and now - d.last_seen_at <= timedelta(minutes=15):
        conn = "online"
    elif d.last_seen_at and now - d.last_seen_at <= timedelta(days=1):
        conn = "idle"
    else:
        conn = "offline"
    return {"id": d.id, "name": d.name, "status": d.status, "connection": conn, "platform": d.platform,
            "extension_version": d.extension_version, "created_at": d.created_at, "last_seen_at": d.last_seen_at,
            "key_rotated_at": d.key_rotated_at, "revoked_at": d.revoked_at, "key_id_hint": d.key_id[:4] + "…"}


@router.get("/devices", tags=["devices"])
def list_devices(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db),
                 page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
                 status: str | None = Query(None, pattern="^(active|rotation_required|revoked)$"),
                 q: str | None = Query(None, max_length=120)) -> dict:
    query = select(Device).order_by(Device.created_at.desc())
    if status:
        query = query.where(Device.status == status)
    if q:
        query = query.where(func.lower(Device.name).contains(q.lower(), autoescape=True))
    rows, meta = paginate(query, db, page, page_size)
    return {"items": [device_dict(d) for d in rows], **meta}


@router.patch("/devices/{device_id}", tags=["devices"])
def rename_device(device_id: str, body: DeviceRename, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    """The name is what verdict history shows as the user, so it can be the person's name."""
    d = db.get(Device, device_id)
    if d is None:
        raise APIError(404, "not_found", "Device not found.")
    if d.name != body.name:
        audit(db, action="device.renamed", target_type="device", target_id=d.id, details={"from": d.name, "to": body.name}, **_actor(ctx))
        d.name = body.name
        db.commit()
    return device_dict(d)


@router.post("/devices/{device_id}/revoke", tags=["devices"])
def revoke_device(device_id: str, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    d = db.get(Device, device_id)
    if d is None:
        raise APIError(404, "not_found", "Device not found.")
    d.status = "revoked"
    d.revoked_at = utcnow()
    audit(db, action="device.revoked", target_type="device", target_id=d.id, details={"name": d.name}, **_actor(ctx))
    db.commit()
    return device_dict(d)


@router.post("/devices/{device_id}/rotate", tags=["devices"])
def require_rotation(device_id: str, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    d = db.get(Device, device_id)
    if d is None:
        raise APIError(404, "not_found", "Device not found.")
    if d.status == "revoked":
        raise APIError(409, "revoked", "A revoked device cannot rotate keys; enrol it again.")
    d.status = "rotation_required"
    audit(db, action="device.rotation_required", target_type="device", target_id=d.id, details={"name": d.name}, **_actor(ctx))
    db.commit()
    return device_dict(d)


def code_dict(c: EnrollmentCode) -> dict:
    now = utcnow()
    state = "revoked" if c.revoked else "expired" if c.expires_at <= now else "used_up" if c.uses >= c.max_uses else "active"
    return {"id": c.id, "label": c.label, "hint": c.code_hint, "created_at": c.created_at, "expires_at": c.expires_at,
            "max_uses": c.max_uses, "uses": c.uses, "state": state}


@router.get("/enrollment-codes", tags=["devices"])
def list_codes(ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    rows = db.execute(select(EnrollmentCode).order_by(EnrollmentCode.created_at.desc()).limit(200)).scalars()
    return {"items": [code_dict(c) for c in rows]}


@router.post("/enrollment-codes", tags=["devices"])
def create_code(body: EnrollmentCodeCreate, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    code = new_enrollment_code()
    norm = normalise_enrollment_code(code)
    lifetime = timedelta(minutes=body.expires_in_minutes) if body.expires_in_minutes is not None else timedelta(hours=body.expires_in_hours)
    row = EnrollmentCode(code_hash=keyed_hash(norm), code_hint=norm[:4], label=body.label, created_by=ctx.user.id,
                         expires_at=utcnow() + lifetime, max_uses=body.max_uses)
    db.add(row)
    db.flush()
    audit(db, action="enrollment_code.created", target_type="enrollment_code", target_id=row.id,
          details={"label": body.label, "max_uses": body.max_uses}, **_actor(ctx))
    db.commit()
    return {**code_dict(row), "code": code, "notice": "This code is shown only once."}


@router.delete("/enrollment-codes/{code_id}", tags=["devices"])
def revoke_code(code_id: str, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    row = db.get(EnrollmentCode, code_id)
    if row is None:
        raise APIError(404, "not_found", "Enrolment code not found.")
    row.revoked = True
    audit(db, action="enrollment_code.revoked", target_type="enrollment_code", target_id=row.id, **_actor(ctx))
    db.commit()
    return code_dict(row)


# --------------------------------------------------------- allow/block lists --

def entry_dict(e: ListEntry, names: dict[str, str]) -> dict:
    now = utcnow()
    return {"id": e.id, "list_type": e.list_type, "match_type": e.match_type, "value": e.value, "reason": e.reason,
            "created_at": e.created_at, "created_by": names.get(e.created_by or "", None), "expires_at": e.expires_at,
            "expired": bool(e.expires_at and e.expires_at <= now), "deleted_at": e.deleted_at,
            "deleted_by": names.get(e.deleted_by or "", None)}


def _user_names(db: Session) -> dict[str, str]:
    return {u.id: u.email for u in db.execute(select(User)).scalars()}


def _list_get(list_type: str, db: Session, include_deleted: bool, q: str | None) -> dict:
    query = select(ListEntry).where(ListEntry.list_type == list_type).order_by(ListEntry.created_at.desc())
    if not include_deleted:
        query = query.where(ListEntry.deleted_at.is_(None))
    if q:
        query = query.where(func.lower(ListEntry.value).contains(q.lower(), autoescape=True))
    names = _user_names(db)
    rows = db.execute(query.limit(1000)).scalars().all()
    conflicts = find_conflicts(list_cache.rules(db))
    return {"items": [entry_dict(e, names) for e in rows], "conflicts": conflicts}


def _list_add(list_type: str, body: ListEntryCreate, ctx: AdminContext, db: Session) -> dict:
    value, fp = normalise_rule_value(body.match_type, body.value)
    if body.expires_at is not None:
        exp = body.expires_at if body.expires_at.tzinfo else body.expires_at.replace(tzinfo=timezone.utc)
        if exp <= utcnow():
            raise APIError(422, "invalid_expiry", "The expiry date must be in the future.")
    else:
        exp = None
    dup = db.execute(select(ListEntry).where(ListEntry.list_type == list_type, ListEntry.match_type == body.match_type,
                                             ListEntry.deleted_at.is_(None),
                                             (ListEntry.url_fingerprint == fp) if fp else (ListEntry.value == value))).scalars().first()
    if dup is not None:
        raise APIError(409, "duplicate_rule", "An identical rule already exists.")
    e = ListEntry(list_type=list_type, match_type=body.match_type, value=value, url_fingerprint=fp, reason=body.reason,
                  created_by=ctx.user.id, expires_at=exp)
    db.add(e)
    db.flush()
    audit(db, action=f"{list_type}list.added", target_type="list_entry", target_id=e.id,
          details={"match_type": body.match_type, "value": value, "reason": body.reason}, **_actor(ctx))
    db.commit()
    list_cache.invalidate()
    rules = list_cache.rules(db)
    conflicts = [c for c in find_conflicts(rules) if e.id in (c["allow_rule"]["id"], c["block_rule"]["id"])]
    return {**entry_dict(e, _user_names(db)), "conflicts": conflicts}


def _list_delete(list_type: str, entry_id: str, ctx: AdminContext, db: Session) -> dict:
    e = db.get(ListEntry, entry_id)
    if e is None or e.list_type != list_type or e.deleted_at is not None:
        raise APIError(404, "not_found", "List entry not found.")
    e.deleted_at = utcnow()
    e.deleted_by = ctx.user.id
    audit(db, action=f"{list_type}list.removed", target_type="list_entry", target_id=e.id,
          details={"value": e.value, "match_type": e.match_type}, **_actor(ctx))
    db.commit()
    list_cache.invalidate()
    return {"ok": True}


@router.get("/allowlist", tags=["policies"])
def get_allowlist(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db), include_deleted: bool = False,
                  q: str | None = Query(None, max_length=200)) -> dict:
    return _list_get("allow", db, include_deleted, q)


@router.post("/allowlist", tags=["policies"])
def add_allow(body: ListEntryCreate, ctx: AdminContext = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    return _list_add("allow", body, ctx, db)


@router.delete("/allowlist/{entry_id}", tags=["policies"])
def del_allow(entry_id: str, ctx: AdminContext = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    return _list_delete("allow", entry_id, ctx, db)


@router.get("/blocklist", tags=["policies"])
def get_blocklist(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db), include_deleted: bool = False,
                  q: str | None = Query(None, max_length=200)) -> dict:
    return _list_get("block", db, include_deleted, q)


@router.post("/blocklist", tags=["policies"])
def add_block(body: ListEntryCreate, ctx: AdminContext = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    return _list_add("block", body, ctx, db)


@router.delete("/blocklist/{entry_id}", tags=["policies"])
def del_block(entry_id: str, ctx: AdminContext = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    return _list_delete("block", entry_id, ctx, db)


@router.get("/policies", tags=["policies"])
def get_policies(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    rs = get_runtime_settings(db)
    return {
        "precedence": PRECEDENCE,
        "precedence_text": PRECEDENCE_TEXT,
        "heuristic_thresholds": rs.heuristic_thresholds.model_dump(),
        "model_thresholds": rs.model_thresholds.model_dump(),
        "actions": rs.actions.model_dump(),
        "threat_intel_action": rs.threat_intel_action,
        "allowlist_overrides_threat_intel": rs.allowlist_overrides_threat_intel,
        "allow_continue_on_block": rs.allow_continue_on_block,
        "offline_behaviour": rs.offline_behaviour,
        "conflicts": find_conflicts(list_cache.rules(db)),
    }


# ----------------------------------------------------------------- settings --

@router.get("/settings", tags=["settings"])
def get_settings_route(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    return get_runtime_settings(db).model_dump(mode="json")


@router.put("/settings", tags=["settings"])
def put_settings(body: RuntimeSettings, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    before = get_runtime_settings(db).model_dump(mode="json")
    if body.model_enforcement != before.get("model_enforcement"):
        raise APIError(422, "use_enforcement_endpoint",
                       "Change the trained-model enforcement mode on the Models page (POST /api/v1/models/enforcement).")
    if body.sandbox_enabled and not before.get("sandbox_enabled"):
        raise APIError(409, "sandbox_unavailable",
                       "Sandboxed analysis cannot be enabled from the console in this release. See docs/KNOWN_LIMITATIONS.md.")
    saved = save_runtime_settings(db, body, ctx.user.id).model_dump(mode="json")
    changed = {k: {"from": before.get(k), "to": v} for k, v in saved.items() if before.get(k) != v}
    audit(db, action="settings.updated", target_type="settings", target_id="runtime", details={"changes": changed}, **_actor(ctx))
    db.commit()
    return saved


@router.get("/system/info", tags=["settings"])
def system_info(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    s = get_settings()
    from .. import __version__

    return {
        "version": __version__,
        "environment": s.env,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema": schema_as_dict(),
        "detection": provider_manager.status(db),
        "redis": get_redis().ping(),
        "cookie_secure": s.cookie_secure,
        "feed_scheduler_enabled": s.feed_scheduler_enabled,
        "training_configured": True,
        "sandbox": {"available": False, "reason": "Sandboxed analysis is disabled by default; see docs/KNOWN_LIMITATIONS.md."},
        "server_time": utcnow(),
    }


@router.get("/audit-logs", tags=["settings"])
def audit_logs(ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db),
               page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
               action: str | None = Query(None, max_length=60), target_id: str | None = Query(None, max_length=64)) -> dict:
    query = select(AuditLog).order_by(AuditLog.at.desc())
    if action:
        query = query.where(AuditLog.action.startswith(action, autoescape=True))
    if target_id:
        query = query.where(AuditLog.target_id == target_id)
    rows, meta = paginate(query, db, page, page_size)
    return {"items": [{"id": r.id, "at": r.at, "actor_type": r.actor_type, "actor": r.actor_label, "action": r.action,
                       "target_type": r.target_type, "target_id": r.target_id, "details": r.details, "ip": r.ip} for r in rows], **meta}


# ----------------------------------------------------------------- feedback --

def feedback_dict(f: Feedback, verdict: Verdict | None = None, names: dict[str, str] | None = None) -> dict:
    d = {"id": f.id, "verdict_id": f.verdict_id, "device_id": f.device_id, "kind": f.kind, "comment": f.comment,
         "status": f.status, "review_notes": f.review_notes, "reviewed_at": f.reviewed_at,
         "reviewer": (names or {}).get(f.reviewer_id or "", None), "created_at": f.created_at}
    if verdict is not None:
        d["verdict"] = verdict_dict(verdict)
    return d


@router.get("/feedback", tags=["feedback"])
def list_feedback(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db),
                  status: str | None = Query(None, pattern="^(pending|approved|rejected)$"),
                  page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=200)) -> dict:
    query = select(Feedback).order_by(Feedback.created_at.desc())
    if status:
        query = query.where(Feedback.status == status)
    rows, meta = paginate(query, db, page, page_size)
    verdicts = {v.id: v for v in db.execute(select(Verdict).where(Verdict.id.in_({r.verdict_id for r in rows if r.verdict_id}))).scalars()}
    names = _user_names(db)
    return {"items": [feedback_dict(r, verdicts.get(r.verdict_id or ""), names) for r in rows], **meta}


@router.post("/feedback/{feedback_id}/review", tags=["feedback"])
def review_feedback(feedback_id: str, body: FeedbackReview, ctx: AdminContext = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    f = db.get(Feedback, feedback_id)
    if f is None:
        raise APIError(404, "not_found", "Feedback not found.")
    f.status = body.decision
    f.review_notes = body.notes
    f.reviewer_id = ctx.user.id
    f.reviewed_at = utcnow()
    audit(db, action=f"feedback.{body.decision}", target_type="feedback", target_id=f.id, details={"notes": body.notes}, **_actor(ctx))
    db.commit()
    return feedback_dict(f, db.get(Verdict, f.verdict_id) if f.verdict_id else None, _user_names(db))


def reviewed_feedback_rows(db: Session):
    """Only administrator-approved feedback becomes a label. Unreviewed or
    rejected feedback is never exported as training data."""
    q = (select(Feedback, Verdict).join(Verdict, Verdict.id == Feedback.verdict_id)
         .where(Feedback.status == "approved").order_by(Feedback.reviewed_at))
    for fb, v in db.execute(q):
        label = 0 if fb.kind == "false_positive" else 1
        yield fb, v, label


@router.get("/feedback/export", tags=["feedback"])
def export_feedback(ctx: AdminContext = Depends(require_analyst), db: Session = Depends(get_db),
                    fmt: str = Query("csv", pattern="^(csv|jsonl)$")):
    rows = list(reviewed_feedback_rows(db))
    audit(db, action="feedback.exported", target_type="feedback", details={"rows": len(rows), "format": fmt}, **_actor(ctx))
    db.commit()
    if fmt == "jsonl":
        def gen_jsonl():
            for fb, v, label in rows:
                yield json.dumps({"feedback_id": fb.id, "verdict_id": v.id, "label": label, "label_name": "phishing" if label else "benign",
                                  "kind": fb.kind, "url_sanitized": v.url_sanitized, "feature_schema_version": v.feature_schema_version,
                                  "features": v.features, "original_risk_level": v.risk_level, "reviewed_at": fb.reviewed_at.isoformat() if fb.reviewed_at else None}) + "\n"
        return StreamingResponse(gen_jsonl(), media_type="application/x-ndjson",
                                 headers={"Content-Disposition": 'attachment; filename="phishguard-reviewed-feedback.jsonl"'})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["feedback_id", "verdict_id", "label", "kind", "url_sanitized", "hostname", "original_risk_level",
                "original_action", "feature_schema_version", "review_notes", "reviewed_at"])
    for fb, v, label in rows:
        w.writerow([fb.id, v.id, label, fb.kind, _csv_safe(v.url_sanitized), _csv_safe(v.hostname or ""), v.risk_level, v.action,
                    v.feature_schema_version, _csv_safe(fb.review_notes), fb.reviewed_at.isoformat() if fb.reviewed_at else ""])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="phishguard-reviewed-feedback.csv"'})


def _csv_safe(value: str) -> str:
    """Prevent spreadsheet formula injection in exported CSV files."""
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


# ------------------------------------------------------------- threat feeds --

@router.get("/threat-feeds", tags=["threat-intelligence"])
def list_feeds(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    return {"items": [feed_as_dict(f) for f in db.execute(select(ThreatFeed).order_by(ThreatFeed.id)).scalars()],
            "phishtank_key_configured": bool(get_settings().phishtank_app_key)}


@router.post("/threat-feeds", tags=["threat-intelligence"])
def create_feed(body: FeedCreate, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    if db.get(ThreatFeed, body.id):
        raise APIError(409, "duplicate_feed", "A feed with this id already exists.")
    if not body.url.lower().startswith("https://"):
        raise APIError(422, "insecure_feed_url", "Custom feed URLs must use https.")
    from phishguard_ti.providers import PROVIDERS

    f = ThreatFeed(id=body.id, provider="url_list", name=body.name, url=body.url, enabled=body.enabled,
                   interval_minutes=body.interval_minutes, attribution=PROVIDERS["url_list"].attribution)
    db.add(f)
    audit(db, action="threat_feed.created", target_type="threat_feed", target_id=f.id, details={"url": body.url}, **_actor(ctx))
    db.commit()
    return feed_as_dict(f)


@router.patch("/threat-feeds/{feed_id}", tags=["threat-intelligence"])
def update_feed(feed_id: str, body: FeedUpdate, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    f = db.get(ThreatFeed, feed_id)
    if f is None:
        raise APIError(404, "not_found", "Feed not found.")
    changes = body.model_dump(exclude_none=True)
    if "url" in changes and f.provider in ("fixture",):
        raise APIError(422, "immutable", "The fixture feed URL cannot be changed.")
    if "url" in changes and not changes["url"].lower().startswith("https://"):
        raise APIError(422, "insecure_feed_url", "Feed URLs must use https.")
    for k, v in changes.items():
        setattr(f, k, v)
    if changes.get("enabled") is False:
        deactivate_feed_entries(db, f.id)
    audit(db, action="threat_feed.updated", target_type="threat_feed", target_id=f.id, details=changes, **_actor(ctx))
    db.commit()
    get_redis().bump_generation("verdicts")
    get_redis().bump_generation("dnr")
    return feed_as_dict(f)


@router.post("/threat-feeds/{feed_id}/refresh", tags=["threat-intelligence"])
def refresh_feed(feed_id: str, ctx: AdminContext = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    f = db.get(ThreatFeed, feed_id)
    if f is None:
        raise APIError(404, "not_found", "Feed not found.")
    if not f.enabled:
        raise APIError(409, "feed_disabled", "Enable the feed before refreshing it.")
    redis = get_redis()
    if not redis.acquire_lock(f"feed:{f.id}", 600):
        raise APIError(409, "sync_in_progress", "This feed is already being synchronised.")
    try:
        result = sync_feed(db, f)
    finally:
        redis.release_lock(f"feed:{f.id}")
    audit(db, action="threat_feed.refreshed", target_type="threat_feed", target_id=f.id, details=result, **_actor(ctx))
    db.commit()
    return {"result": result, "feed": feed_as_dict(f)}


def _unused(*_a):  # keep linters quiet about helpers imported for typing
    return and_
