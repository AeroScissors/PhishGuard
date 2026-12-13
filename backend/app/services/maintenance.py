"""Retention purge and background feed scheduling."""

from __future__ import annotations

import logging
import threading
from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from ..db import SessionLocal
from ..models import AdminSession, AuditLog, EnrollmentCode, Feedback, Verdict, utcnow
from ..redis_client import get_redis
from .settings_service import get_runtime_settings
from .threat_intel import due_feeds, sync_feed

log = logging.getLogger("phishguard.maintenance")


def purge_expired(db: Session) -> dict:
    rs = get_runtime_settings(db)
    now = utcnow()
    out = {}
    out["feedback"] = db.execute(delete(Feedback).where(Feedback.created_at < now - timedelta(days=rs.retention_days_feedback))).rowcount
    out["verdicts"] = db.execute(delete(Verdict).where(Verdict.created_at < now - timedelta(days=rs.retention_days_verdicts))).rowcount
    out["audit_logs"] = db.execute(delete(AuditLog).where(AuditLog.at < now - timedelta(days=rs.retention_days_audit))).rowcount
    out["sessions"] = db.execute(delete(AdminSession).where(AdminSession.expires_at < now - timedelta(days=1))).rowcount
    out["enrollment_codes"] = db.execute(delete(EnrollmentCode).where(EnrollmentCode.expires_at < now - timedelta(days=30))).rowcount
    db.commit()
    return out


class Scheduler:
    """A small in-process loop. A Redis lock makes sure only one worker runs a
    job at a time when several API workers are started."""

    def __init__(self, interval_seconds: int = 60) -> None:
        self.interval = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_purge = None

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="phishguard-scheduler", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def tick(self) -> None:
        redis = get_redis()
        with SessionLocal() as db:
            for feed in due_feeds(db):
                if not redis.acquire_lock(f"feed:{feed.id}", 900):
                    continue
                try:
                    result = sync_feed(db, feed)
                    log.info("feed %s synced: %s", feed.id, result)
                except Exception:  # noqa: BLE001 - never let the loop die
                    log.exception("feed %s sync crashed", feed.id)
                    db.rollback()
                finally:
                    redis.release_lock(f"feed:{feed.id}")
            now = utcnow()
            if (self._last_purge is None or now - self._last_purge > timedelta(hours=6)) and redis.acquire_lock("purge", 3600):
                try:
                    log.info("retention purge: %s", purge_expired(db))
                    self._last_purge = now
                except Exception:  # noqa: BLE001
                    log.exception("retention purge failed")
                    db.rollback()

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                log.exception("scheduler tick failed")


scheduler = Scheduler()
