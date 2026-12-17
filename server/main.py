from fastapi import FastAPI

from server.config import settings
from server.errors import register_exception_handlers
from server.models import format_utc, utcnow
from server.routers import agent_sync, auth, children, enroll, policy


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
    )
    register_exception_handlers(app)

    app.include_router(auth.router)
    app.include_router(children.router)
    app.include_router(enroll.router)
    app.include_router(policy.router)
    app.include_router(agent_sync.router)

    @app.get("/health", tags=["system"])
    def health():
        return {"status": "ok", "server_time": format_utc(utcnow())}

    return app


app = create_app()
