from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False)  # admin | analyst | viewer
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    password_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AdminSession(Base):
    __tablename__ = "admin_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    csrf_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    user_agent: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class EnrollmentCode(Base):
    __tablename__ = "enrollment_codes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    code_hint: Mapped[str] = mapped_column(String(8), nullable=False)
    label: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    max_uses: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    uses: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_id: Mapped[str] = mapped_column(String(24), unique=True, nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="active", nullable=False)  # active | rotation_required | revoked
    platform: Mapped[str] = mapped_column(String(60), default="", nullable=False)
    extension_version: Mapped[str] = mapped_column(String(30), default="", nullable=False)
    enrollment_code_id: Mapped[str | None] = mapped_column(ForeignKey("enrollment_codes.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    key_rotated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Verdict(Base):
    __tablename__ = "verdicts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    url_sanitized: Mapped[str] = mapped_column(String(600), nullable=False)
    url_fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    hostname: Mapped[str | None] = mapped_column(String(260), index=True)
    registrable_domain: Mapped[str | None] = mapped_column(String(260), index=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(8), nullable=False, index=True)
    decision_source: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    risk_score: Mapped[float | None] = mapped_column(Float)
    score_type: Mapped[str] = mapped_column(String(32), nullable=False)
    detection_mode: Mapped[str] = mapped_column(String(20), nullable=False)
    model_version: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    feature_schema_version: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    explanations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    features: Mapped[dict | None] = mapped_column(JSON)
    policy: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    threat_intel: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    trigger: Mapped[str] = mapped_column(String(24), nullable=False, default="unknown")
    cached: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # What the browser did with the verdict: alert_only or enforce; null for console checks and older extensions.
    browser_mode: Mapped[str | None] = mapped_column(String(16))
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    user_proceeded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Trained-model enforcement in force for this check ("" when no trained model was active).
    enforcement_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    # True when warnings-only mode turned a model "block" into "warn".
    action_capped: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    # Monitoring mode: what the trained model would have decided (not enforced).
    shadow: Mapped[dict | None] = mapped_column(JSON)


class Feedback(Base):
    __tablename__ = "feedback"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    verdict_id: Mapped[str | None] = mapped_column(ForeignKey("verdicts.id", ondelete="SET NULL"), index=True)
    device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(24), nullable=False)  # false_positive | false_negative
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", index=True)
    reviewer_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    review_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class ListEntry(Base):
    __tablename__ = "list_entries"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    list_type: Mapped[str] = mapped_column(String(8), nullable=False, index=True)  # allow | block
    match_type: Mapped[str] = mapped_column(String(24), nullable=False)  # exact_url | exact_host | host_and_subdomains
    value: Mapped[str] = mapped_column(String(600), nullable=False)  # host, or sanitised URL for display
    url_fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class SettingRow(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[dict | list | str | int | float | bool | None] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_by: Mapped[str | None] = mapped_column(String(36))


class ThreatFeed(Base):
    __tablename__ = "threat_feeds"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    provider: Mapped[str] = mapped_column(String(30), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    url: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    interval_minutes: Mapped[int] = mapped_column(Integer, default=360, nullable=False)
    attribution: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    is_fixture: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    entry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (UniqueConstraint("feed_id", "url_fingerprint", name="uq_indicator_feed_url"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    feed_id: Mapped[str] = mapped_column(ForeignKey("threat_feeds.id", ondelete="CASCADE"), nullable=False)
    url_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(260), nullable=False, index=True)
    url_sanitized: Mapped[str] = mapped_column(String(600), nullable=False)
    features: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    feature_schema_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)


class ModelVersion(Base):
    __tablename__ = "model_versions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # model_id from the manifest
    model_version: Mapped[str] = mapped_column(String(40), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(120), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    training_date: Mapped[str] = mapped_column(String(40), nullable=False)
    dataset_provenance: Mapped[str] = mapped_column(Text, nullable=False)
    metrics: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    evaluation_methodology: Mapped[str] = mapped_column(Text, nullable=False)
    decision_threshold: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    # skops | phishguard_tree_json | xgboost_json | xgboost_char_stack (see detection providers/artifacts.py)
    artifact_format: Mapped[str] = mapped_column(String(32), nullable=False, default="skops", server_default="skops")
    explanation_method: Mapped[str] = mapped_column(String(40), nullable=False, default="", server_default="")
    # Thresholds the trainer picked on validation data. Shown to admins, never applied automatically.
    recommended_thresholds: Mapped[dict | None] = mapped_column(JSON)
    # Further results reported by the training run in metrics.json (for example an
    # independent evaluation). Shown to admins as reported, never measured by PhishGuard.
    evaluation_report: Mapped[dict | None] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="registered")  # registered | active | inactive | invalid
    compatible: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    metrics_valid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    validation_messages: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    registered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    activated_by: Mapped[str | None] = mapped_column(String(36))
    previous_active_id: Mapped[str | None] = mapped_column(String(64))
    # Trained-model thresholds in Settings just before this model was activated;
    # restored when it is rolled back, so the previous model gets its own back.
    previous_model_thresholds: Mapped[dict | None] = mapped_column(JSON)


class RetrainingJob(Base):
    __tablename__ = "retraining_jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    params: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    dataset_file: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    dataset_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    label_counts: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    actor_type: Mapped[str] = mapped_column(String(10), nullable=False)  # user | device | system
    actor_id: Mapped[str | None] = mapped_column(String(64))
    actor_label: Mapped[str] = mapped_column(String(254), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    target_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    ip: Mapped[str] = mapped_column(String(45), nullable=False, default="")


Index("ix_verdicts_created_risk", Verdict.created_at, Verdict.risk_level)
Index("ix_list_entries_active", ListEntry.list_type, ListEntry.deleted_at)
