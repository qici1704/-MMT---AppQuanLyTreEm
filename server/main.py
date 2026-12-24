from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from dashboard.child_router import router as child_router
from dashboard.router import STATIC_DIR as DASHBOARD_STATIC_DIR
from dashboard.router import router as dashboard_router
from server.config import settings
from server.db import SessionLocal
from server.errors import register_exception_handlers
from server.models import format_utc, utcnow
from server.routers import agent_sync, auth, children, data_retention, enroll, events, policy, reports, requests


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    # Automatically purge events older than 90 days on server startup (F3/F5)
    try:
        db = SessionLocal()
        try:
            data_retention.purge_expired_data(db)
        finally:
            db.close()
    except Exception:
        pass
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        lifespan=_lifespan,
    )
    register_exception_handlers(app)

    # REST & WebSocket APIs
    app.include_router(auth.router)
    app.include_router(children.router)
    app.include_router(enroll.router)
    app.include_router(policy.router)
    app.include_router(agent_sync.router)
    app.include_router(events.router)
    app.include_router(requests.router)
    app.include_router(reports.router)
    app.include_router(data_retention.router)

    # Parent Dashboard & Child Transparency Portal (Jinja2 + HTMX)
    app.mount("/dashboard/static", StaticFiles(directory=str(DASHBOARD_STATIC_DIR)), name="dashboard_static")
    app.include_router(dashboard_router)
    app.include_router(child_router)

    @app.get("/", include_in_schema=False)
    def root_redirect():
        return RedirectResponse("/dashboard/overview", status_code=303)

    @app.get("/health", tags=["system"])
    def health():
        return {"status": "ok", "server_time": format_utc(utcnow())}

    return app


app = create_app()
