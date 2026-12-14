from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from . import __version__
from .config import get_settings
from .db import SessionLocal
from .errors import install_error_handlers
from .routers import admin, auth, models_routes, public, reports
from .routers.auth import ensure_setup_token
from .services.bundled_models import activate_on_first_install, install_bundled_models
from .services.maintenance import scheduler
from .services.threat_intel import ensure_default_feeds

log = logging.getLogger("phishguard")

CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    try:
        with SessionLocal() as db:
            ensure_default_feeds(db)
            ensure_setup_token(db)
            db.commit()
    except Exception:  # noqa: BLE001 - readiness reports the failure; don't crash-loop
        log.exception("startup initialisation failed; /api/v1/ready will report not ready")
    installed: list[dict] = []
    try:
        with SessionLocal() as db:
            installed = install_bundled_models(db)
            for result in installed:
                log.info("bundled model %s: %s", result.get("model_id"), result.get("action") or result.get("messages"))
            db.commit()
    except Exception:  # noqa: BLE001 - a bundled model problem must not stop the API
        log.exception("bundled models could not be installed; heuristic protection stays active")
    try:
        with SessionLocal() as db:
            if model_id := activate_on_first_install(db, installed):
                log.info("bundled model %s: turned on in monitoring-only mode (the heuristic rules still decide)", model_id)
            db.commit()
    except Exception:  # noqa: BLE001 - activation is optional; the installed models stay registered
        log.exception("the recommended model could not be turned on; heuristic protection stays active")
    if settings.feed_scheduler_enabled and settings.env != "test":
        scheduler.start()
    yield
    scheduler.stop()


def create_app() -> FastAPI:
    settings = get_settings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    docs = settings.env != "production"
    app = FastAPI(
        title="PhishGuard API",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs" if docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs else None,
    )
    install_error_handlers(app)

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type"],
            max_age=600,
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        rid = request.headers.get("x-request-id", "")
        if not (8 <= len(rid) <= 64 and all(c.isalnum() or c == "-" for c in rid)):
            rid = uuid.uuid4().hex
        request.state.request_id = rid
        response = await call_next(request)
        h = response.headers
        h["X-Request-ID"] = rid
        h.setdefault("Content-Security-Policy", CSP if not request.url.path.startswith("/api/docs") else
                     "default-src 'self'; img-src 'self' data: https://fastapi.tiangolo.com; "
                     "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net")
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        if settings.cookie_secure:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    for r in (public.router, auth.router, auth.users_router, admin.router, models_routes.router, reports.router):
        app.include_router(r)
    return app


app = create_app()
