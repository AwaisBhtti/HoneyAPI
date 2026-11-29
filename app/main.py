from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles

from app.api.admin import router as admin_router
from app.api.auth import router as auth_router
from app.api.console import router as console_router
from app.api.data import router as data_router
from app.api.decoy import router as decoy_router
from app.api.export import router as export_router
from app.api.replay import router as replay_router
from app.config import MAX_BODY_BYTES
from app.db.seed import seed_db
from app.security.errors import error_response, register_error_handlers


def create_app() -> FastAPI:
    app = FastAPI(
        title="HoneyAPI",
        description="Deception and Intrusion Telemetry Service",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    register_error_handlers(app)

    @app.middleware("http")
    async def body_size_cap(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_BODY_BYTES:
            return error_response(413, "PAYLOAD_TOO_LARGE", "Request body exceeds limit")
        return await call_next(request)

    static_dir = Path(__file__).resolve().parent / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    app.include_router(console_router)
    app.include_router(auth_router)
    app.include_router(data_router)
    app.include_router(admin_router)
    app.include_router(export_router)
    app.include_router(replay_router)
    app.include_router(decoy_router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/openapi.json")
    def openapi_disabled() -> None:
        # Without this route the framework's own 404 would not use the stable error shape.
        raise HTTPException(status_code=404, detail={"error": {"code": "NOT_FOUND", "message": "Not found"}})

    return app


_seeded = seed_db()
if _seeded:
    print("Seeded users (save these passwords, they will not be shown again):")
    for _user, _pw in _seeded.items():
        print(f"  {_user}: {_pw}")
app = create_app()


def get_app() -> FastAPI:
    """Entry point for uvicorn: uvicorn app.main:get_app --factory"""
    return app
