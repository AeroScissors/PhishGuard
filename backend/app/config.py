from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

INSECURE_SECRETS = {"", "changeme", "change-me", "secret", "dev", "development"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PHISHGUARD_", env_file=None, extra="ignore")

    env: str = Field(default="production", description="production | development | test")
    secret_key: str = Field(default="", description="Server secret used for HMAC (API keys, URL fingerprints). >= 32 chars.")
    database_url: str = "postgresql+psycopg://phishguard@localhost:5432/phishguard"
    redis_url: str = "redis://localhost:6379/0"
    data_dir: Path = Path("/data")
    models_dir: Path | None = None
    bundled_models_dir: Path | None = None
    # The shipped model the console's set-up guide offers.
    recommended_model_id: str = "xgb-multisource-v1"
    # On a fresh install, turn the recommended model on in monitoring-only mode
    # (the heuristic rules still decide). Set to false to start on the rules alone.
    activate_bundled_model: bool = True
    exports_dir: Path | None = None
    cookie_secure: bool = True
    local_console_access: bool = False
    session_idle_minutes: int = 30
    session_absolute_hours: int = 12
    cors_origins: list[str] = Field(default_factory=list)
    trusted_proxy_count: int = 0
    allow_mock_provider: bool = False
    phishtank_app_key: str = ""
    feed_scheduler_enabled: bool = True
    feed_max_bytes: int = 50 * 1024 * 1024
    public_url: str = ""

    @field_validator("env")
    @classmethod
    def _env(cls, v: str) -> str:
        v = v.lower()
        if v not in ("production", "development", "test"):
            raise ValueError("PHISHGUARD_ENV must be production, development or test")
        return v

    @model_validator(mode="after")
    def _check(self) -> "Settings":
        if self.env == "production":
            if self.secret_key.lower() in INSECURE_SECRETS or len(self.secret_key) < 32:
                raise ValueError("PHISHGUARD_SECRET_KEY must be set to a random value of at least 32 characters in production")
            if self.allow_mock_provider:
                raise ValueError("The mock detection provider can never be enabled in production")
        if self.env != "production" and not self.secret_key:
            self.secret_key = "insecure-development-secret-key-do-not-use-in-prod"
        if self.models_dir is None:
            self.models_dir = self.data_dir / "models"
        if self.exports_dir is None:
            self.exports_dir = self.data_dir / "exports"
        return self

    @property
    def secret_bytes(self) -> bytes:
        return self.secret_key.encode("utf-8")

    @property
    def mock_allowed(self) -> bool:
        return self.env == "test" and self.allow_mock_provider


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
