from __future__ import annotations

import os
from datetime import timedelta

from sqlalchemy import select

from app.models import AdminSession, AuditLog, User, utcnow
from app.routers.auth import ensure_setup_token

from .conftest import PASSWORD, login, make_user


def test_initial_setup_with_one_time_token(client, db):
    assert client.get("/api/v1/auth/setup-status").json() == {"setup_required": True, "local_console": False}
    ensure_setup_token(db)
    from app.config import get_settings

    token_file = get_settings().data_dir / "setup_token"
    assert token_file.exists()
    if os.name == "posix":  # Windows has no POSIX mode bits (it uses ACLs); the server runs in a Linux container
        assert oct(token_file.stat().st_mode & 0o777) == "0o600"
    token = token_file.read_text().strip()

    bad = client.post("/api/v1/auth/setup", json={"setup_token": "x" * 20, "email": "a@example.com", "password": PASSWORD})
    assert bad.status_code == 403
    weak = client.post("/api/v1/auth/setup", json={"setup_token": token, "email": "a@example.com", "password": "short"})
    assert weak.status_code == 422
    ok = client.post("/api/v1/auth/setup", json={"setup_token": token, "email": "Admin@Example.com", "password": PASSWORD})
    assert ok.status_code == 200, ok.text
    assert ok.json()["user"]["email"] == "admin@example.com"
    assert ok.json()["user"]["role"] == "admin"
    assert not token_file.exists()
    again = client.post("/api/v1/auth/setup", json={"setup_token": token, "email": "b@example.com", "password": PASSWORD})
    assert again.status_code == 409


def test_setup_token_cli_prints_setup_link(tmp_path, monkeypatch, capsys):
    from app.cli import cmd_setup_token
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    (tmp_path / "setup_token").write_text("tok-123456789abc\n")
    monkeypatch.setattr(settings, "public_url", "")
    assert cmd_setup_token(None) == 0
    first, second = capsys.readouterr().out.splitlines()
    assert first == "tok-123456789abc"
    assert second == "Open this link to finish setup: https://localhost/setup#token=tok-123456789abc"
    monkeypatch.setattr(settings, "public_url", "https://pg.example.test/")
    assert cmd_setup_token(None) == 0
    assert capsys.readouterr().out.splitlines()[1] == "Open this link to finish setup: https://pg.example.test/setup#token=tok-123456789abc"


def test_desktop_access_before_first_admin_and_revocation(client, db, monkeypatch):
    from app.config import get_settings

    settings = get_settings()
    ensure_setup_token(db)
    token = (settings.data_dir / "setup_token").read_text().strip()
    endpoint = "https://localhost/api/v1/auth/local-access"
    assert client.post(endpoint, json={"setup_token": token}).status_code == 403
    monkeypatch.setattr(settings, "local_console_access", True)
    assert client.post("/api/v1/auth/local-access", json={"setup_token": token}).status_code == 403
    assert client.get("/api/v1/auth/setup-status").json()["local_console"] is False
    assert client.get("https://localhost/api/v1/auth/setup-status").json() == {"setup_required": True, "local_console": True}
    assert client.get("https://localhost/api/v1/analytics").status_code == 401  # knowing the address opens nothing
    assert client.post(endpoint, json={"setup_token": "z" * 24}).status_code == 403
    assert client.post(endpoint, json={"setup_token": token}).status_code == 200
    info = client.get("https://localhost/api/v1/auth/me")
    assert info.json()["local_access"] is True
    assert db.scalar(select(User.id).limit(1)) is None
    assert client.get("https://localhost/api/v1/analytics").status_code == 200
    csrf = client.cookies.get("pg_csrf")
    old_cookies = dict(client.cookies)
    body = {"email": "local-admin", "password": PASSWORD}
    assert client.post(f"{endpoint}/administrator", json=body).status_code == 403
    created = client.post(f"{endpoint}/administrator", json=body, headers={"X-CSRF-Token": csrf})
    assert created.status_code == 200, created.text
    assert client.get("https://localhost/api/v1/auth/me").json()["local_access"] is False
    client.cookies.clear()
    client.cookies.update(old_cookies)
    assert client.get("https://localhost/api/v1/auth/me").status_code == 401
    assert client.post(endpoint, json={"setup_token": token}).status_code == 409


def test_session_cookie_flags(client):
    make_user()
    r = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    assert r.status_code == 200
    cookies = r.headers.get_list("set-cookie")
    sess = next(c for c in cookies if c.startswith("pg_session="))
    assert "HttpOnly" in sess and "Secure" in sess and "samesite=strict" in sess.lower()
    csrf_cookie = next(c for c in cookies if c.startswith("pg_csrf="))
    assert "HttpOnly" not in csrf_cookie


def test_login_wrong_password_and_lockout(client, db):
    make_user()
    for _ in range(10):
        r = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "wrong-password-123"})
        assert r.status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    assert r.status_code == 423
    user = db.execute(select(User)).scalars().one()
    assert user.locked_until is not None
    assert db.execute(select(AuditLog).where(AuditLog.action == "auth.login_failed")).scalars().first() is not None


def test_unknown_user_same_error(client):
    r = client.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": "whatever-password"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "invalid_credentials"


def test_login_rate_limited(client):
    # The limit (20 per minute) uses fixed one-minute windows. If the minute changes
    # during the test, the attempts split over two windows, so send up to 41: one
    # window then always holds at least 21 (the old version failed at a minute boundary).
    blocked = None
    for n in range(1, 42):
        r = client.post("/api/v1/auth/login", json={"email": "x@example.com", "password": "nope-nope-nope"})
        if r.status_code == 429:
            blocked = (n, r)
            break
        assert r.status_code == 401
    assert blocked is not None, "no attempt was rate limited"
    assert blocked[0] >= 21  # the first 20 attempts are never limited
    assert blocked[1].headers.get("retry-after") == "60"


def test_csrf_required_for_unsafe_methods(client):
    make_user()
    adm = login(client, "admin@example.com")
    r = client.post("/api/v1/enrollment-codes", json={"label": "x"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
    r = client.post("/api/v1/enrollment-codes", json={"label": "x"}, headers={"X-CSRF-Token": "forged-token-value"})
    assert r.status_code == 403
    assert adm.post("/api/v1/enrollment-codes", json={"label": "x"}).status_code == 200


def test_unauthenticated_admin_routes_rejected(client):
    for path in ("/api/v1/verdicts", "/api/v1/analytics", "/api/v1/devices", "/api/v1/settings",
                 "/api/v1/allowlist", "/api/v1/models", "/api/v1/reports/summary", "/api/v1/users", "/api/v1/audit-logs"):
        r = client.get(path)
        assert r.status_code == 401, path
        assert r.json()["error"]["code"] in ("not_authenticated", "session_expired")


def test_rbac_viewer_and_analyst(client):
    make_user("viewer@example.com", "viewer")
    make_user("analyst@example.com", "analyst")
    v = login(client, "viewer@example.com")
    assert v.get("/api/v1/verdicts").status_code == 200
    assert v.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "bad.test", "reason": "test"}).status_code == 403
    assert v.get("/api/v1/users").status_code == 403
    assert v.put("/api/v1/settings", json={}).status_code == 403
    client.cookies.clear()
    a = login(client, "analyst@example.com")
    assert a.post("/api/v1/blocklist", json={"match_type": "exact_host", "value": "bad.test", "reason": "test"}).status_code == 200
    assert a.post("/api/v1/enrollment-codes", json={"label": "x"}).status_code == 403
    assert a.post("/api/v1/models/deactivate").status_code == 403


def test_privilege_escalation_blocked(client):
    make_user("admin@example.com", "admin")
    make_user("viewer@example.com", "viewer")
    v = login(client, "viewer@example.com")
    me = v.get("/api/v1/auth/me").json()["user"]
    r = v.patch(f"/api/v1/users/{me['id']}", json={"role": "admin"})
    assert r.status_code == 403
    # unknown fields are rejected outright
    client.cookies.clear()
    adm = login(client, "admin@example.com")
    r = adm.post("/api/v1/users", json={"email": "n@example.com", "role": "viewer", "password": PASSWORD, "is_superuser": True})
    assert r.status_code == 422


def test_last_admin_cannot_be_demoted(client):
    make_user()
    adm = login(client, "admin@example.com")
    me = adm.get("/api/v1/auth/me").json()["user"]
    r = adm.patch(f"/api/v1/users/{me['id']}", json={"role": "viewer"})
    assert r.status_code in (400, 409)


def test_session_idle_expiry_and_logout(client, db):
    make_user()
    adm = login(client, "admin@example.com")
    assert adm.get("/api/v1/auth/me").status_code == 200
    sess = db.execute(select(AdminSession)).scalars().one()
    sess.last_seen_at = utcnow() - timedelta(hours=2)
    db.commit()
    assert adm.get("/api/v1/auth/me").status_code == 401
    adm = login(client, "admin@example.com")
    assert adm.post("/api/v1/auth/logout").status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_password_change_revokes_other_sessions(client):
    from fastapi.testclient import TestClient

    from app.main import app

    make_user()
    adm1 = login(client, "admin@example.com")
    with TestClient(app, base_url="https://testserver") as other:
        adm2 = login(other, "admin@example.com")
        r = adm1.post("/api/v1/auth/change-password", json={"current_password": PASSWORD, "new_password": "another-long-password-99"})
        assert r.status_code == 200
        assert adm2.get("/api/v1/auth/me").status_code == 401
    assert adm1.get("/api/v1/auth/me").status_code == 200


def test_background_refresh_is_not_activity(client, admin, db):
    """The console's automatic refreshes must not keep an unattended session alive."""
    def age_session(minutes: int):
        db.expire_all()
        sess = db.execute(select(AdminSession)).scalars().one()
        sess.last_seen_at = utcnow() - timedelta(minutes=minutes)
        db.commit()
        return sess

    age_session(5)
    assert admin.get("/api/v1/devices", headers={"X-PhishGuard-Background": "1"}).status_code == 200
    db.expire_all()
    assert utcnow() - db.execute(select(AdminSession)).scalars().one().last_seen_at > timedelta(minutes=4)
    assert admin.get("/api/v1/devices").status_code == 200  # a real request is activity
    db.expire_all()
    assert utcnow() - db.execute(select(AdminSession)).scalars().one().last_seen_at < timedelta(minutes=1)
    age_session(24 * 60)  # past the idle limit: a background refresh gets no new life either
    assert admin.get("/api/v1/devices", headers={"X-PhishGuard-Background": "1"}).status_code == 401


def test_username_instead_of_email(client, admin):
    r = admin.post("/api/v1/users", json={"email": " Analyst ", "role": "viewer", "password": PASSWORD})
    assert r.status_code == 200, r.text
    assert r.json()["email"] == "analyst"
    for bad in ("two words", "tab\tname"):
        r = admin.post("/api/v1/users", json={"email": bad, "role": "viewer", "password": PASSWORD})
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_username", bad
    assert login(client, "ANALYST").csrf  # signs in with the username; replaces the admin's session
