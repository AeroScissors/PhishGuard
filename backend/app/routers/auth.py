from __future__ import annotations

import logging
import os
from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import audit
from ..config import get_settings
from ..db import get_db
from ..deps import CSRF_COOKIE, SESSION_COOKIE, SETUP_HASH_SETTING, AdminContext, admin_context, client_ip, rate_limit, require_admin
from ..errors import APIError
from ..models import AdminSession, SettingRow, User, utcnow
from ..schemas import ChangePasswordRequest, FirstAdminRequest, LocalAccessRequest, LoginRequest, SetupRequest, UserCreate, UserUpdate
from ..security import (
    constant_time_equals,
    hash_password,
    keyed_hash,
    password_needs_rehash,
    random_token,
    validate_password_strength,
    verify_password,
)
from ..services.settings_service import get_value, set_value

log = logging.getLogger("phishguard.auth")
router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
users_router = APIRouter(prefix="/api/v1/users", tags=["users"])

MAX_FAILED_LOGINS = 10
LOCKOUT_MINUTES = 15
SETUP_TOKEN_FILE = "setup_token"


def user_dict(u: User) -> dict:
    return {"id": u.id, "email": u.email, "display_name": u.display_name, "role": u.role, "active": u.active,
            "created_at": u.created_at, "last_login_at": u.last_login_at, "locked": bool(u.locked_until and u.locked_until > utcnow())}


def _valid_login(name: str) -> str:
    """A username (or an email address, as before). Stored lower-case in users.email."""
    name = name.strip().lower()
    if not 3 <= len(name) <= 254 or not name.isprintable() or any(c.isspace() for c in name):
        raise APIError(422, "invalid_username", "Enter a username of 3 to 254 characters, without spaces.")
    return name


def ensure_setup_token(db: Session) -> None:
    """Create a one-time setup token when no user exists yet."""
    if db.execute(select(func.count(User.id))).scalar_one() > 0:
        return
    settings = get_settings()
    path = settings.data_dir / SETUP_TOKEN_FILE
    if get_value(db, SETUP_HASH_SETTING) and path.exists():
        return
    token = random_token(24)
    set_value(db, SETUP_HASH_SETTING, keyed_hash(token))
    db.commit()
    try:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(token + "\n")
        log.warning("Initial setup required. Read the one-time setup token with: "
                    "docker compose exec backend cat %s", path)
    except OSError:
        log.error("Could not write the setup token file; create the first administrator with "
                  "'docker compose exec backend phishguard create-admin'")


def _issue_session(db: Session, user_id: str | None, request: Request, response: Response) -> str:
    settings = get_settings()
    token, csrf = random_token(32), random_token(24)
    now = utcnow()
    db.add(AdminSession(token_hash=keyed_hash(token), csrf_hash=keyed_hash(csrf), user_id=user_id,
                        expires_at=now + timedelta(hours=settings.session_absolute_hours),
                        user_agent=request.headers.get("user-agent", "")[:200]))
    common = {"secure": settings.cookie_secure, "samesite": "strict", "path": "/"}
    response.set_cookie(SESSION_COOKIE, token, httponly=True, max_age=settings.session_absolute_hours * 3600, **common)
    response.set_cookie(CSRF_COOKIE, csrf, httponly=False, max_age=settings.session_absolute_hours * 3600, **common)
    return csrf


@router.get("/setup-status")
def setup_status(request: Request, db: Session = Depends(get_db)) -> dict:
    return {"setup_required": db.execute(select(func.count(User.id))).scalar_one() == 0, "local_console": _is_local_console(request)}


def _is_local_console(request: Request) -> bool:
    """A desktop install opened on its own computer: PhishGuard Setup's link opens it without an account."""
    return get_settings().local_console_access and request.url.hostname == "localhost"


@router.post("/setup")
def initial_setup(body: SetupRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    rate_limit(f"setup:{client_ip(request)}", 5)
    setup = _pending_setup(db)
    if not setup or not constant_time_equals(setup.value, keyed_hash(body.setup_token.strip())):
        raise APIError(403, "invalid_setup_token", "The setup token is invalid.")
    return _create_first_admin(body, setup, request, response, db)


def _pending_setup(db: Session) -> SettingRow | None:
    setup = db.get(SettingRow, SETUP_HASH_SETTING, populate_existing=True, with_for_update=True)
    if db.scalar(select(User.id).limit(1)) is not None:
        raise APIError(409, "already_set_up", "Initial setup has already been completed.")
    return setup if setup and setup.value else None


@router.post("/local-access")
def local_access(body: LocalAccessRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    if not _is_local_console(request):
        raise APIError(403, "local_access_disabled", "Open the local console from PhishGuard Setup.")
    rate_limit(f"local-access:{client_ip(request)}", 20)
    setup = _pending_setup(db)
    if not setup or not constant_time_equals(setup.value, keyed_hash(body.setup_token.strip())):
        raise APIError(403, "invalid_setup_token", "The setup link is invalid. Open PhishGuard from Setup again.")
    _issue_session(db, None, request, response)
    db.commit()
    return {"ok": True}


@router.post("/local-access/administrator")
def add_first_admin(body: FirstAdminRequest, request: Request, response: Response,
                    ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    if ctx.session.user_id is not None:
        raise APIError(409, "already_set_up", "Use the Users section to add another administrator.")
    setup = _pending_setup(db)
    if not setup:
        raise APIError(409, "local_access_ended", "Local console access has ended.")
    return _create_first_admin(body, setup, request, response, db)


def _create_first_admin(body: FirstAdminRequest, setup: SettingRow, request: Request, response: Response, db: Session) -> dict:
    problem = validate_password_strength(body.password)
    if problem:
        raise APIError(422, "weak_password", problem)
    user = User(email=_valid_login(body.email), display_name=body.display_name, password_hash=hash_password(body.password), role="admin")
    db.add(user)
    db.flush()
    setup.value = None
    csrf = _issue_session(db, user.id, request, response)
    audit(db, actor_type="user", actor_id=user.id, actor_label=user.email, action="setup.completed", target_type="user",
          target_id=user.id, ip=client_ip(request))
    db.commit()
    try:
        (get_settings().data_dir / SETUP_TOKEN_FILE).unlink(missing_ok=True)
    except OSError:
        pass
    return {"user": user_dict(user), "csrf_token": csrf}


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    ip = client_ip(request)
    rate_limit(f"login:{ip}", 20)
    email = body.email.strip().lower()
    user = db.execute(select(User).where(User.email == email)).scalars().first()
    now = utcnow()
    if user is not None and user.locked_until and user.locked_until > now:
        verify_password(None, body.password)
        raise APIError(423, "account_locked", "Too many failed sign-in attempts. Try again later.")
    ok = verify_password(user.password_hash if user else None, body.password)
    if not ok or user is None or not user.active:
        if user is not None:
            user.failed_logins += 1
            if user.failed_logins >= MAX_FAILED_LOGINS:
                user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
                user.failed_logins = 0
            audit(db, actor_type="user", actor_id=user.id, actor_label=user.email, action="auth.login_failed", ip=ip)
            db.commit()
        raise APIError(401, "invalid_credentials", "Incorrect username or password.")
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    csrf = _issue_session(db, user.id, request, response)
    audit(db, actor_type="user", actor_id=user.id, actor_label=user.email, action="auth.login", ip=ip)
    db.commit()
    return {"user": user_dict(user), "csrf_token": csrf}


@router.post("/logout")
def logout(response: Response, ctx: AdminContext = Depends(admin_context), db: Session = Depends(get_db)) -> dict:
    sess = db.get(AdminSession, ctx.session.id)
    if sess:
        sess.revoked = True
    audit(db, actor_type="user", actor_id=ctx.user.id, actor_label=ctx.user.email, action="auth.logout", ip=ctx.ip)
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(request: Request, ctx: AdminContext = Depends(admin_context)) -> dict:
    return {"user": user_dict(ctx.user), "local_access": ctx.session.user_id is None,
            "csrf_token_present": bool(request.cookies.get(CSRF_COOKIE))}


@router.post("/change-password")
def change_password(body: ChangePasswordRequest, ctx: AdminContext = Depends(admin_context), db: Session = Depends(get_db)) -> dict:
    if ctx.session.user_id is None:
        raise APIError(409, "account_required", "Create an administrator in Settings first.")
    user = db.get(User, ctx.user.id)
    if not verify_password(user.password_hash, body.current_password):
        raise APIError(403, "invalid_credentials", "The current password is incorrect.")
    problem = validate_password_strength(body.new_password)
    if problem:
        raise APIError(422, "weak_password", problem)
    user.password_hash = hash_password(body.new_password)
    user.password_changed_at = utcnow()
    for s in db.execute(select(AdminSession).where(AdminSession.user_id == user.id, AdminSession.id != ctx.session.id)).scalars():
        s.revoked = True
    audit(db, actor_type="user", actor_id=user.id, actor_label=user.email, action="auth.password_changed", ip=ctx.ip)
    db.commit()
    return {"ok": True}


@users_router.get("")
def list_users(ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    return {"items": [user_dict(u) for u in db.execute(select(User).order_by(User.created_at)).scalars()]}


@users_router.post("")
def create_user(body: UserCreate, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    if ctx.session.user_id is None:
        raise APIError(409, "account_required", "Create the first administrator in Settings first.")
    email = _valid_login(body.email)
    if db.execute(select(User).where(User.email == email)).scalars().first():
        raise APIError(409, "email_taken", "A user with this username already exists.")
    problem = validate_password_strength(body.password)
    if problem:
        raise APIError(422, "weak_password", problem)
    user = User(email=email, display_name=body.display_name, role=body.role, password_hash=hash_password(body.password))
    db.add(user)
    db.flush()
    audit(db, actor_type="user", actor_id=ctx.user.id, actor_label=ctx.user.email, action="user.created",
          target_type="user", target_id=user.id, details={"role": body.role, "email": email}, ip=ctx.ip)
    db.commit()
    return user_dict(user)


@users_router.patch("/{user_id}")
def update_user(user_id: str, body: UserUpdate, ctx: AdminContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    user = db.get(User, user_id)
    if user is None:
        raise APIError(404, "not_found", "User not found.")
    if user.id == ctx.user.id and (body.role not in (None, "admin") or body.active is False):
        raise APIError(409, "self_lockout", "You cannot remove your own administrator access.")
    changes = body.model_dump(exclude_none=True)
    if user.role == "admin" and (changes.get("role", "admin") != "admin" or changes.get("active") is False):
        admins = db.execute(select(func.count(User.id)).where(User.role == "admin", User.active.is_(True))).scalar_one()
        if admins <= 1:
            raise APIError(409, "last_admin", "At least one active administrator is required.")
    for k, v in changes.items():
        setattr(user, k, v)
    if changes.get("active") is False or "role" in changes:
        for s in db.execute(select(AdminSession).where(AdminSession.user_id == user.id)).scalars():
            s.revoked = True
    audit(db, actor_type="user", actor_id=ctx.user.id, actor_label=ctx.user.email, action="user.updated",
          target_type="user", target_id=user.id, details=changes, ip=ctx.ip)
    db.commit()
    return user_dict(user)
