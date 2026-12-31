"""FastAPI application factory."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.api.routes_files import router as files_router
from app.api.routes_investigations import router as investigations_router
from app.config import Settings, get_settings
from app.core.errors import StegensicsError
from app.core.schemas import HealthResponse
from app.storage.db import Database


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    db = Database(settings.database_url)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        settings.files_dir.mkdir(parents=True, exist_ok=True)
        db.create_all()
        yield
        db.dispose()

    app = FastAPI(
        title="Stegensics API",
        version=settings.app_version,
        description="CTF Forensics Copilot backend.",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.db = db

    @app.exception_handler(StegensicsError)
    async def _handle_stegensics_error(_: Request, exc: StegensicsError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message}},
        )

    app.include_router(files_router, prefix="/api/v1")
    app.include_router(investigations_router, prefix="/api/v1")

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            app=settings.app_name,
            version=settings.app_version,
            pipeline_version=settings.pipeline_version,
        )

    return app


app = create_app()
