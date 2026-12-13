"""Backend integration tests run against a real PostgreSQL and Redis.

Set PHISHGUARD_TEST_DATABASE_URL / PHISHGUARD_TEST_REDIS_URL to point at
throwaway instances (the test database is wiped). All URLs used are on
reserved test domains (.test, .example, example.com/net/org) or synthetic.
"""

from __future__ import annotations

import os
import tempfile

import pytest

_DATA = tempfile.mkdtemp(prefix="phishguard-test-")
os.environ["PHISHGUARD_ENV"] = "test"
os.environ["PHISHGUARD_SECRET_KEY"] = "test-secret-key-for-automated-tests-only-0123456789"
os.environ["PHISHGUARD_DATABASE_URL"] = os.environ.get(
    "PHISHGUARD_TEST_DATABASE_URL", "postgresql+psycopg://phishguard:pgdev@localhost/phishguard_test")
os.environ["PHISHGUARD_REDIS_URL"] = os.environ.get("PHISHGUARD_TEST_REDIS_URL", "redis://localhost:6379/15")
os.environ["PHISHGUARD_DATA_DIR"] = _DATA
os.environ["PHISHGUARD_ALLOW_MOCK_PROVIDER"] = "true"
os.environ["PHISHGUARD_FEED_SCHEDULER_ENABLED"] = "false"

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.db import Base, SessionLocal, get_engine  # noqa: E402
from app.models import User  # noqa: E402
from app.redis_client import get_redis  # noqa: E402
from app.security import hash_password  # noqa: E402

PASSWORD = "correct-horse-battery-staple-42"


@pytest.fixture(scope="session", autouse=True)
def _schema():
    engine = get_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)


@pytest.fixture(autouse=True)
def _clean():
    engine = get_engine()
    with engine.begin() as conn:
        names = ", ".join(t.name for t in reversed(Base.metadata.sorted_tables))
        conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    r = get_redis()
    r._client.flushdb()
    r._down_until = 0
    r._local_counters = {}
    r._local_gen = {}
    from app.services.model_registry import provider_manager
    from app.services.policy import list_cache
    from app.services import settings_service

    provider_manager.set_test_override(None)
    provider_manager._gen = -1
    list_cache._gen = -1
    settings_service._cache = None
    yield


@pytest.fixture()
def client():
    from app.main import app

    with TestClient(app, base_url="https://testserver") as c:
        yield c


@pytest.fixture()
def db():
    s = SessionLocal()
    yield s
    s.close()


def make_user(email: str = "admin@example.com", role: str = "admin", password: str = PASSWORD) -> User:
    with SessionLocal() as s:
        u = User(email=email, display_name=email.split("@")[0], password_hash=hash_password(password), role=role)
        s.add(u)
        s.commit()
        return u


class Admin:
    def __init__(self, client: TestClient, csrf: str):
        self.c = client
        self.csrf = csrf

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def _h(self, kw):
        h = dict(kw.pop("headers", {}) or {})
        h["X-CSRF-Token"] = self.csrf
        return h

    def post(self, url, **kw):
        return self.c.post(url, headers=self._h(kw), **kw)

    def put(self, url, **kw):
        return self.c.put(url, headers=self._h(kw), **kw)

    def patch(self, url, **kw):
        return self.c.patch(url, headers=self._h(kw), **kw)

    def delete(self, url, **kw):
        return self.c.delete(url, headers=self._h(kw), **kw)


def login(client: TestClient, email: str, password: str = PASSWORD) -> Admin:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return Admin(client, r.json()["csrf_token"])


@pytest.fixture()
def admin(client) -> Admin:
    make_user("admin@example.com", "admin")
    return login(client, "admin@example.com")


def enroll_device(adm: Admin, name: str = "Test laptop") -> tuple[str, str]:
    r = adm.post("/api/v1/enrollment-codes", json={"label": "tests", "max_uses": 5})
    assert r.status_code == 200, r.text
    code = r.json()["code"]
    r = adm.c.post("/api/v1/enroll", json={"enrollment_code": code, "device_name": name, "platform": "linux"})
    assert r.status_code == 200, r.text
    return r.json()["device_id"], r.json()["api_key"]


@pytest.fixture()
def device(admin) -> dict:
    device_id, key = enroll_device(admin)
    return {"id": device_id, "key": key, "headers": {"Authorization": f"Bearer {key}"}}
