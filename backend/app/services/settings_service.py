from __future__ import annotations

import threading
from typing import Literal

from pydantic import BaseModel, Field, model_validator
from sqlalchemy.orm import Session

from ..models import SettingRow, utcnow
from ..redis_client import get_redis

Action = Literal["allow", "warn", "block"]


class ThresholdSettings(BaseModel):
    suspicious: float = Field(ge=0, le=100)
    high: float = Field(ge=0, le=100)

    @model_validator(mode="after")
    def _order(self) -> "ThresholdSettings":
        if not self.suspicious < self.high:
            raise ValueError("the suspicious threshold must be lower than the high-risk threshold")
        return self


class ActionMap(BaseModel):
    low: Action = "allow"
    suspicious: Action = "warn"
    high: Action = "block"
    unknown: Action = "warn"


class RuntimeSettings(BaseModel):
    heuristic_thresholds: ThresholdSettings = ThresholdSettings(suspicious=30, high=60)
    model_thresholds: ThresholdSettings = ThresholdSettings(suspicious=50, high=80)
    actions: ActionMap = ActionMap()
    allow_continue_on_block: bool = False
    allowlist_overrides_threat_intel: bool = False
    threat_intel_action: Action = "block"
    offline_behaviour: Literal["allow", "warn", "block"] = "warn"
    extension_timeout_ms: int = Field(default=2500, ge=300, le=15000)
    cache_ttl_seconds: int = Field(default=300, ge=0, le=86400)
    extension_cache_ttl_seconds: int = Field(default=600, ge=0, le=86400)
    check_rate_limit_per_minute: int = Field(default=600, ge=10, le=100000)
    retention_days_verdicts: int = Field(default=90, ge=1, le=3650)
    retention_days_feedback: int = Field(default=365, ge=1, le=3650)
    retention_days_audit: int = Field(default=365, ge=30, le=3650)
    store_feature_values: bool = True
    sandbox_enabled: bool = False


_KEY = "runtime"
_lock = threading.Lock()
_cache: tuple[int, RuntimeSettings] | None = None


def get_runtime_settings(db: Session) -> RuntimeSettings:
    global _cache
    gen = get_redis().generation("settings")
    with _lock:
        if _cache is not None and _cache[0] == gen:
            return _cache[1]
    row = db.get(SettingRow, _KEY)
    settings = RuntimeSettings.model_validate(row.value) if row and isinstance(row.value, dict) else RuntimeSettings()
    with _lock:
        _cache = (gen, settings)
    return settings


def save_runtime_settings(db: Session, settings: RuntimeSettings, user_id: str | None) -> RuntimeSettings:
    global _cache
    row = db.get(SettingRow, _KEY)
    data = settings.model_dump(mode="json")
    if row is None:
        db.add(SettingRow(key=_KEY, value=data, updated_by=user_id))
    else:
        row.value = data
        row.updated_at = utcnow()
        row.updated_by = user_id
    db.flush()
    redis = get_redis()
    redis.bump_generation("settings")
    redis.bump_generation("verdicts")
    with _lock:
        _cache = None
    return settings


def get_value(db: Session, key: str, default=None):
    row = db.get(SettingRow, key)
    return default if row is None else row.value


def set_value(db: Session, key: str, value, user_id: str | None = None) -> None:
    row = db.get(SettingRow, key)
    if row is None:
        db.add(SettingRow(key=key, value=value, updated_by=user_id))
    else:
        row.value = value
        row.updated_at = utcnow()
        row.updated_by = user_id
