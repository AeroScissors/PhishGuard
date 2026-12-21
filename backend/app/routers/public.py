"""Endpoints used by the browser extension (device API keys) and health checks."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ..audit import audit
from ..db import get_db
from ..deps import DeviceContext, client_ip, device_context, device_context_for_rotation, rate_limit
from ..errors import APIError
from ..models import Device, EnrollmentCode, Feedback, ListEntry, ThreatFeed, ThreatIndicator, Verdict, utcnow
from ..redis_client import get_redis
from ..schemas import CheckRequest, EnrollRequest, FeedbackRequest
from ..security import keyed_hash, new_api_key, normalise_enrollment_code
from ..services.checker import check_and_record
from ..services.model_registry import provider_manager
from ..services.policy import list_cache, policy_version
from ..services.settings_service import get_runtime_settings

router = APIRouter(prefix="/api/v1")

MAX_DNR_RULES = 4500


@router.get("/health", tags=["health"])
def health() -> dict:
    """Liveness: the process is running."""
    return {"status": "ok"}


@router.get("/ready", tags=["health"])
def ready(db: Session = Depends(get_db)) -> dict:
    """Readiness: database reachable; Redis optional (degraded without it)."""
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:  # noqa: BLE001
        db_ok = False
    redis_ok = get_redis().ping()
    if not db_ok:
        raise APIError(503, "not_ready", "Database is not reachable.", {"database": False, "redis": redis_ok})
    return {"status": "ready" if redis_ok else "degraded", "database": db_ok, "redis": redis_ok,
            "detection": provider_manager.status(db)}


def _extension_config(db: Session) -> dict:
    rs = get_runtime_settings(db)
    return {
        "offline_behaviour": rs.offline_behaviour,
        "browser_mode": rs.browser_mode,
        "timeout_ms": rs.extension_timeout_ms,
        "cache_ttl_seconds": rs.extension_cache_ttl_seconds,
        "blocking_rules_version": _rules_version(db),
        "policy_version": policy_version(db),
        "detection": provider_manager.status(db),
        "server_time": utcnow().isoformat(),
    }


def _rules_version(db: Session) -> str:
    # The expiry marker changes when a temporary rule expires, so browsers drop
    # an expired block rule at their next sync instead of keeping it forever.
    r = get_redis()
    return f"{r.generation('lists')}.{r.generation('dnr')}.{list_cache.expiry_marker(db)}"


@router.post("/enroll", tags=["extension"])
def enroll(body: EnrollRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    ip = client_ip(request)
    rate_limit(f"enroll:{ip}", 10)
    code_hash = keyed_hash(normalise_enrollment_code(body.enrollment_code))
    code = db.execute(select(EnrollmentCode).where(EnrollmentCode.code_hash == code_hash).with_for_update()).scalars().first()
    now = utcnow()
    if code is None or code.revoked or code.expires_at <= now or code.uses >= code.max_uses:
        audit(db, actor_type="system", actor_id=None, action="device.enroll_failed", details={"device_name": body.device_name}, ip=ip)
        db.commit()
        raise APIError(400, "invalid_enrollment_code", "The enrolment code is invalid, expired or already used.")
    full_key, key_id, key_hash = new_api_key()
    device = Device(name=body.device_name, key_id=key_id, key_hash=key_hash, platform=body.platform,
                    extension_version=body.extension_version, enrollment_code_id=code.id, last_seen_at=now)
    code.uses += 1
    db.add(device)
    db.flush()
    audit(db, actor_type="device", actor_id=device.id, actor_label=device.name, action="device.enrolled",
          target_type="device", target_id=device.id, details={"enrollment_code": code.code_hint}, ip=ip)
    db.commit()
    return {"device_id": device.id, "device_name": device.name, "api_key": full_key, "config": _extension_config(db)}


@router.post("/check", tags=["extension"])
def check(body: CheckRequest, ctx: DeviceContext = Depends(device_context), db: Session = Depends(get_db)) -> dict:
    rs = get_runtime_settings(db)
    rate_limit(f"check:{ctx.device.id}", rs.check_rate_limit_per_minute)
    return check_and_record(db, body.url, ctx.device, body.trigger, browser_mode=body.browser_mode)


@router.post("/feedback", tags=["extension"])
def submit_feedback(body: FeedbackRequest, ctx: DeviceContext = Depends(device_context), db: Session = Depends(get_db)) -> dict:
    rate_limit(f"feedback:{ctx.device.id}", 20)
    verdict = db.get(Verdict, body.verdict_id)
    if verdict is None or verdict.device_id != ctx.device.id:
        raise APIError(404, "verdict_not_found", "The verdict was not found for this device.")
    existing = db.execute(select(Feedback).where(Feedback.verdict_id == verdict.id, Feedback.device_id == ctx.device.id)).scalars().first()
    if existing is not None:
        return {"feedback_id": existing.id, "status": existing.status, "duplicate": True}
    fb = Feedback(verdict_id=verdict.id, device_id=ctx.device.id, kind=body.kind, comment=body.comment)
    db.add(fb)
    db.flush()
    audit(db, actor_type="device", actor_id=ctx.device.id, actor_label=ctx.device.name, action="feedback.submitted",
          target_type="feedback", target_id=fb.id, details={"kind": body.kind}, ip=ctx.ip)
    db.commit()
    return {"feedback_id": fb.id, "status": fb.status, "duplicate": False}


@router.post("/verdicts/{verdict_id}/proceeded", tags=["extension"])
def record_proceeded(verdict_id: str, ctx: DeviceContext = Depends(device_context), db: Session = Depends(get_db)) -> dict:
    verdict = db.get(Verdict, verdict_id)
    if verdict is None or verdict.device_id != ctx.device.id:
        raise APIError(404, "verdict_not_found", "The verdict was not found for this device.")
    if verdict.action == "block" and not get_runtime_settings(db).allow_continue_on_block:
        raise APIError(409, "not_permitted", "Policy does not allow continuing to blocked websites.")
    verdict.user_proceeded = True
    db.commit()
    return {"ok": True}


@router.get("/extension/config", tags=["extension"])
def extension_config(ctx: DeviceContext = Depends(device_context), db: Session = Depends(get_db)) -> dict:
    data = _extension_config(db)
    data["device"] = {"id": ctx.device.id, "name": ctx.device.name, "status": ctx.device.status}
    return data


@router.get("/extension/blocking-rules", tags=["extension"])
def blocking_rules(ctx: DeviceContext = Depends(device_context), db: Session = Depends(get_db)) -> dict:
    """Known-bad hosts and URLs for declarativeNetRequest. Only entries that can
    be expressed without secrets (no redacted query values) are included."""
    now = utcnow()
    rules: list[dict] = []
    entries = db.execute(select(ListEntry).where(ListEntry.list_type == "block", ListEntry.deleted_at.is_(None))).scalars()
    allow_hosts = {
        e.value for e in db.execute(select(ListEntry).where(ListEntry.list_type == "allow", ListEntry.deleted_at.is_(None),
                                                             ListEntry.match_type != "exact_url")).scalars()
        if e.expires_at is None or e.expires_at > now
    }
    for e in entries:
        if e.expires_at is not None and e.expires_at <= now:
            continue
        if e.match_type == "exact_url":
            if "[redacted]" in e.value or e.value.endswith("..."):
                continue
            rules.append({"kind": "url", "value": e.value, "source": "admin_blocklist"})
        else:
            rules.append({"kind": "host", "value": e.value, "include_subdomains": e.match_type == "host_and_subdomains",
                          "source": "admin_blocklist"})
    rs = get_runtime_settings(db)
    if rs.threat_intel_action == "block":
        q = (select(ThreatIndicator.url_sanitized, ThreatIndicator.hostname)
             .join(ThreatFeed, ThreatFeed.id == ThreatIndicator.feed_id)
             .where(ThreatIndicator.active.is_(True), ThreatFeed.enabled.is_(True))
             .order_by(ThreatIndicator.last_seen.desc()).limit(MAX_DNR_RULES))
        for url, host in db.execute(q):
            if len(rules) >= MAX_DNR_RULES:
                break
            if "[redacted]" in url or url.endswith("...") or (rs.allowlist_overrides_threat_intel and host in allow_hosts):
                continue
            rules.append({"kind": "url", "value": url, "source": "threat_intel"})
    return {"version": _rules_version(db), "generated_at": now.isoformat(), "rules": rules[:MAX_DNR_RULES]}


@router.post("/devices/self/rotate", tags=["extension"])
def rotate_own_key(ctx: DeviceContext = Depends(device_context_for_rotation), db: Session = Depends(get_db)) -> dict:
    full_key, key_id, key_hash = new_api_key()
    device = ctx.device
    device.key_id, device.key_hash = key_id, key_hash
    device.status = "active"
    device.key_rotated_at = utcnow()
    audit(db, actor_type="device", actor_id=device.id, actor_label=device.name, action="device.key_rotated",
          target_type="device", target_id=device.id, ip=ctx.ip)
    db.commit()
    return {"device_id": device.id, "api_key": full_key}


@router.get("/extension/feedback-status/{verdict_id}", tags=["extension"])
def feedback_status(verdict_id: str, ctx: DeviceContext = Depends(device_context), db: Session = Depends(get_db)) -> dict:
    fb = db.execute(select(Feedback).where(Feedback.verdict_id == verdict_id, Feedback.device_id == ctx.device.id)).scalars().first()
    return {"submitted": fb is not None, "status": fb.status if fb else None}


def active_device_count(db: Session, hours: int = 24) -> int:
    since = utcnow() - timedelta(hours=hours)
    return db.query(Device).filter(Device.status != "revoked", Device.last_seen_at >= since).count()
