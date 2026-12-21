from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .errors import APIError
from .models import AdminSession, Device, SettingRow, User, utcnow
from .redis_client import get_redis
from .security import constant_time_equals, keyed_hash, parse_api_key

SESSION_COOKIE = "pg_session"
CSRF_COOKIE = "pg_csrf"
CSRF_HEADER = "x-csrf-token"
SETUP_HASH_SETTING = "setup_token_hash"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

ROLE_LEVEL = {"viewer": 1, "analyst": 2, "admin": 3}


def client_ip(request: Request) -> str:
    n = get_settings().trusted_proxy_count
    if n > 0:
        xff = request.headers.get("x-forwarded-for", "")
        hops = [h.strip() for h in xff.split(",") if h.strip()]
        if len(hops) >= n:
            return hops[-n][:45]
    return (request.client.host if request.client else "")[:45]


def rate_limit(key: str, limit: int, window_seconds: int = 60) -> None:
    count = get_redis().hit(key, window_seconds)
    if count > limit:
        raise APIError(429, "rate_limited", "Too many requests. Please slow down.", headers={"Retry-After": str(window_seconds)})


@dataclass
class AdminContext:
    user: User
    session: AdminSession
    ip: str

    def require(self, role: str) -> None:
        if ROLE_LEVEL.get(self.user.role, 0) < ROLE_LEVEL[role]:
            raise APIError(403, "forbidden", f"This action requires the {role} role.")


def _load_session(request: Request, db: Session) -> tuple[User, AdminSession]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token or len(token) > 200:
        raise APIError(401, "not_authenticated", "Sign in required.")
    sess = db.execute(select(AdminSession).where(AdminSession.token_hash == keyed_hash(token))).scalars().first()
    now = utcnow()
    settings = get_settings()
    if sess is None or sess.revoked or sess.expires_at <= now or now - sess.last_seen_at > timedelta(minutes=settings.session_idle_minutes):
        raise APIError(401, "session_expired", "Your session has expired. Please sign in again.")
    if sess.user_id is None:
        setup = db.get(SettingRow, SETUP_HASH_SETTING)
        if not settings.local_console_access or request.url.hostname != "localhost" or not setup or not setup.value:
            raise APIError(401, "session_expired", "Local console access has ended. Please sign in again.")
        user = User(email="Local setup", display_name="Local access", role="admin", active=True, created_at=sess.created_at)
    else:
        user = db.get(User, sess.user_id)
    if user is None or not user.active:
        raise APIError(401, "not_authenticated", "Sign in required.")
    # The console's automatic refreshes are not activity, so an unattended console still times out.
    if now - sess.last_seen_at > timedelta(seconds=30) and request.headers.get("x-phishguard-background") != "1":
        sess.last_seen_at = now
        db.commit()
    return user, sess


def admin_context(request: Request, db: Session = Depends(get_db)) -> AdminContext:
    user, sess = _load_session(request, db)
    if request.method not in SAFE_METHODS:
        header = request.headers.get(CSRF_HEADER, "")
        if not header or not constant_time_equals(keyed_hash(header), sess.csrf_hash):
            raise APIError(403, "csrf_failed", "Missing or invalid CSRF token.")
    return AdminContext(user=user, session=sess, ip=client_ip(request))


def require_role(role: str):
    def dep(ctx: AdminContext = Depends(admin_context)) -> AdminContext:
        ctx.require(role)
        return ctx

    return dep


require_viewer = require_role("viewer")
require_analyst = require_role("analyst")
require_admin = require_role("admin")


@dataclass
class DeviceContext:
    device: Device
    ip: str


def _authenticate_device(request: Request, db: Session, *, allow_rotation_required: bool) -> DeviceContext:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise APIError(401, "missing_api_key", "An enrolled device API key is required.", headers={"WWW-Authenticate": "Bearer"})
    parsed = parse_api_key(auth[7:].strip())
    if parsed is None:
        raise APIError(401, "invalid_api_key", "The API key is invalid.", headers={"WWW-Authenticate": "Bearer"})
    key_id, secret = parsed
    ip = client_ip(request)
    device = db.execute(select(Device).where(Device.key_id == key_id)).scalars().first()
    if device is None or not constant_time_equals(device.key_hash, keyed_hash(secret)):
        rate_limit(f"badkey:{ip}", 30)
        raise APIError(401, "invalid_api_key", "The API key is invalid.", headers={"WWW-Authenticate": "Bearer"})
    if device.status == "revoked":
        raise APIError(401, "device_revoked", "This device has been revoked by an administrator.")
    if device.status == "rotation_required" and not allow_rotation_required:
        raise APIError(401, "key_rotation_required", "This device must rotate its API key.")
    now = utcnow()
    if device.last_seen_at is None or now - device.last_seen_at > timedelta(seconds=60):
        device.last_seen_at = now
        db.commit()
    return DeviceContext(device=device, ip=ip)


def device_context(request: Request, db: Session = Depends(get_db)) -> DeviceContext:
    return _authenticate_device(request, db, allow_rotation_required=False)


def device_context_for_rotation(request: Request, db: Session = Depends(get_db)) -> DeviceContext:
    return _authenticate_device(request, db, allow_rotation_required=True)
