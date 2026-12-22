from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Trigger = Literal["click", "auxclick", "keyboard", "navigation", "address_bar", "redirect", "popup", "manual", "blocking_rule", "unknown"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class CheckRequest(StrictModel):
    url: str = Field(min_length=1, max_length=8192)
    trigger: Trigger = "unknown"
    browser_mode: Literal["alert_only", "enforce"] | None = None  # older extensions send nothing


class ConsoleCheckRequest(StrictModel):
    url: str = Field(min_length=1, max_length=8192)


class EnrollRequest(StrictModel):
    enrollment_code: str = Field(min_length=8, max_length=40)
    device_name: str = Field(min_length=1, max_length=120)
    platform: str = Field(default="", max_length=60)
    extension_version: str = Field(default="", max_length=30)

    @field_validator("device_name", "platform", "extension_version")
    @classmethod
    def _printable(cls, v: str) -> str:
        if any(ord(c) < 32 for c in v):
            raise ValueError("control characters are not allowed")
        return v


class DeviceRename(StrictModel):
    name: str = Field(min_length=1, max_length=120, pattern=r"^[^\x00-\x1f]+$")


class FeedbackRequest(StrictModel):
    verdict_id: str = Field(min_length=36, max_length=36)
    kind: Literal["false_positive", "false_negative"] = "false_positive"
    comment: str = Field(default="", max_length=1000)


class LoginRequest(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class FirstAdminRequest(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    display_name: str = Field(default="", max_length=120)
    password: str = Field(min_length=1, max_length=256)


class SetupRequest(FirstAdminRequest):
    setup_token: str = Field(min_length=10, max_length=200)


class LocalAccessRequest(StrictModel):
    setup_token: str = Field(min_length=10, max_length=200)


class ChangePasswordRequest(StrictModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class UserCreate(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    display_name: str = Field(default="", max_length=120)
    role: Literal["admin", "analyst", "viewer"]
    password: str = Field(min_length=1, max_length=256)


class UserUpdate(StrictModel):
    display_name: str | None = Field(default=None, max_length=120)
    role: Literal["admin", "analyst", "viewer"] | None = None
    active: bool | None = None


class ListEntryCreate(StrictModel):
    match_type: Literal["exact_url", "exact_host", "host_and_subdomains"]
    value: str = Field(min_length=1, max_length=2048)
    reason: str = Field(min_length=3, max_length=500)
    expires_at: datetime | None = None


class EnrollmentCodeCreate(StrictModel):
    label: str = Field(default="", max_length=120)
    max_uses: int = Field(default=1, ge=1, le=1000)
    expires_in_hours: int = Field(default=72, ge=1, le=24 * 30)
    expires_in_minutes: int | None = Field(default=None, ge=5, le=60)


class FeedbackReview(StrictModel):
    decision: Literal["approved", "rejected"]
    notes: str = Field(default="", max_length=2000)


class ModelActivate(StrictModel):
    confirm: bool = False
    reason: str = Field(default="", max_length=500)
    # Also set the trained-model thresholds to the ones the model's manifest
    # recommends (chosen on its validation data). Off unless asked for.
    apply_recommended_thresholds: bool = False
    # Every activation starts in a conservative mode. Full enforcement (the model
    # may block) is a separate, confirmed step: POST /api/v1/models/enforcement.
    enforcement: Literal["monitor", "warn_only"] = "monitor"


class EnforcementUpdate(StrictModel):
    mode: Literal["monitor", "warn_only", "enforce"]
    confirm: bool = False
    reason: str = Field(default="", max_length=500)


class RetrainingCreate(StrictModel):
    include_reviewed_feedback: bool = True
    include_threat_feeds: bool = False
    note: str = Field(default="", max_length=500)


class FeedUpdate(StrictModel):
    enabled: bool | None = None
    interval_minutes: int | None = Field(default=None, ge=15, le=10080)
    url: str | None = Field(default=None, max_length=500)
    name: str | None = Field(default=None, max_length=120)


class FeedCreate(StrictModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,38}$")
    name: str = Field(min_length=1, max_length=120)
    url: str = Field(min_length=8, max_length=500)
    interval_minutes: int = Field(default=360, ge=15, le=10080)
    enabled: bool = False
