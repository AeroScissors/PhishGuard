from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..db import get_db
from ..deps import AdminContext, require_analyst, require_viewer
from ..errors import APIError
from ..models import Device, Feedback, Verdict, utcnow
from ..services.model_registry import provider_manager
from .admin import _csv_safe

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])

MAX_RANGE_DAYS = 366
MAX_EXPORT_ROWS = 100_000


def _range(date_from: datetime | None, date_to: datetime | None) -> tuple[datetime, datetime]:
    end = date_to or utcnow()
    start = date_from or (end - timedelta(days=30))
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    if start >= end:
        raise APIError(422, "invalid_range", "The start date must be before the end date.")
    if end - start > timedelta(days=MAX_RANGE_DAYS):
        raise APIError(422, "range_too_large", f"Reports cover at most {MAX_RANGE_DAYS} days.")
    return start, end


@router.get("/summary")
def summary(ctx: AdminContext = Depends(require_viewer), db: Session = Depends(get_db),
            date_from: datetime | None = None, date_to: datetime | None = None) -> dict:
    start, end = _range(date_from, date_to)
    window = (Verdict.created_at >= start, Verdict.created_at < end)
    by_risk = dict(db.execute(select(Verdict.risk_level, func.count(Verdict.id)).where(*window).group_by(Verdict.risk_level)).all())
    by_action = dict(db.execute(select(Verdict.action, func.count(Verdict.id)).where(*window).group_by(Verdict.action)).all())
    by_source = dict(db.execute(select(Verdict.decision_source, func.count(Verdict.id)).where(*window).group_by(Verdict.decision_source)).all())
    by_mode = dict(db.execute(select(Verdict.detection_mode, func.count(Verdict.id)).where(*window).group_by(Verdict.detection_mode)).all())
    top = db.execute(
        select(Verdict.registrable_domain, func.count(Verdict.id))
        .where(*window, Verdict.action != "allow", Verdict.registrable_domain.is_not(None))
        .group_by(Verdict.registrable_domain).order_by(func.count(Verdict.id).desc()).limit(20)
    ).all()
    devices = db.execute(
        select(Device.name, func.count(Verdict.id)).join(Verdict, Verdict.device_id == Device.id)
        .where(*window).group_by(Device.name).order_by(func.count(Verdict.id).desc()).limit(20)
    ).all()
    fb = dict(db.execute(select(Feedback.status, func.count(Feedback.id))
                         .where(Feedback.created_at >= start, Feedback.created_at < end).group_by(Feedback.status)).all())
    total = sum(by_risk.values())
    return {
        "range": {"from": start, "to": end},
        "generated_at": utcnow(),
        "total_checks": total,
        "by_risk_level": {k: by_risk.get(k, 0) for k in ("low", "suspicious", "high", "unknown")},
        "by_action": {k: by_action.get(k, 0) for k in ("allow", "warn", "block")},
        "by_decision_source": by_source,
        "by_detection_mode": by_mode,
        "alert_only_flagged": db.execute(select(func.count(Verdict.id)).where(
            *window, Verdict.action.in_(("warn", "block")), Verdict.browser_mode == "alert_only")).scalar_one(),
        "proceeded_after_warning": db.execute(select(func.count(Verdict.id)).where(*window, Verdict.user_proceeded.is_(True))).scalar_one(),
        "top_blocked_or_warned_domains": [{"domain": d, "count": n} for d, n in top],
        "checks_by_device": [{"device": d, "count": n} for d, n in devices],
        "feedback": {k: fb.get(k, 0) for k in ("pending", "approved", "rejected")},
        "detection_status": provider_manager.status(db),
        "notes": [
            "Counts describe link checks recorded by PhishGuard; they are not a measure of detection accuracy.",
            "Heuristic scores are rule-based risk scores, not probabilities.",
            "Warn and block counts are the server's verdicts. Browsers in alert-only mode opened those pages; alert_only_flagged counts them.",
        ],
    }


@router.get("/verdicts.csv")
def export_verdicts(ctx: AdminContext = Depends(require_analyst), db: Session = Depends(get_db),
                    date_from: datetime | None = None, date_to: datetime | None = None,
                    flagged_only: bool = Query(False)):
    start, end = _range(date_from, date_to)
    q = select(Verdict).where(Verdict.created_at >= start, Verdict.created_at < end).order_by(Verdict.created_at)
    if flagged_only:
        q = q.where(Verdict.action != "allow")
    q = q.limit(MAX_EXPORT_ROWS)
    names = {d.id: d.name for d in db.execute(select(Device)).scalars()}
    audit(db, actor_type="user", actor_id=ctx.user.id, actor_label=ctx.user.email, action="report.exported",
          target_type="verdicts", details={"from": start.isoformat(), "to": end.isoformat(), "flagged_only": flagged_only}, ip=ctx.ip)
    db.commit()

    def gen():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["checked_at", "url_sanitized", "hostname", "risk_level", "action", "decision_source",
                    "score", "score_type", "detection_mode", "device", "summary", "user_proceeded", "browser_mode"])
        yield buf.getvalue()
        for v in db.execute(q).scalars():
            buf.seek(0)
            buf.truncate(0)
            w.writerow([v.created_at.isoformat(), _csv_safe(v.url_sanitized), _csv_safe(v.hostname or ""), v.risk_level, v.action,
                        v.decision_source, "" if v.risk_score is None else round(v.risk_score, 2), v.score_type,
                        v.detection_mode, _csv_safe(names.get(v.device_id or "", "")), _csv_safe(v.summary), v.user_proceeded, v.browser_mode or ""])
            yield buf.getvalue()

    stamp = start.strftime("%Y%m%d") + "-" + end.strftime("%Y%m%d")
    return StreamingResponse(gen(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="phishguard-verdicts-{stamp}.csv"'})
