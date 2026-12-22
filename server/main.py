from contextlib import asynccontextmanager

from fastapi import FastAPI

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
        # Ignore before initial migration runs
        pass
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        lifespan=_lifespan,
    )
    register_exception_handlers(app)

    app.include_router(auth.router)
    app.include_router(children.router)
    app.include_router(enroll.router)
    app.include_router(policy.router)
    app.include_router(agent_sync.router)
    app.include_router(events.router)
    app.include_router(requests.router)
    app.include_router(reports.router)
    app.include_router(data_retention.router)

    @app.get("/health", tags=["system"])
    def health():
        return {"status": "ok", "server_time": format_utc(utcnow())}

    return app


app = create_app()
