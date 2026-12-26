"""FastAPI application entrypoint for the FW2 recon automation backend."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
import uvicorn

from app.api.health import router as health_router
from app.api.scans import router as scans_router
from app.core import database as db
from app.core.config import get_settings
from app.services.job_manager import cancel_all_jobs


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite on startup and cancel running jobs on shutdown."""
    db.init_db()
    try:
        yield
    finally:
        await cancel_all_jobs()


def create_app() -> FastAPI:
    """Build and configure the FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "FW2 Recon Automation Backend — strictly scoped to local lab "
            "targets (DVWA and OWASP Juice Shop)."
        ),
        lifespan=lifespan,
    )
    app.include_router(health_router)
    app.include_router(scans_router)
    return app


app = create_app()


if __name__ == "__main__":
    cfg = get_settings()
    uvicorn.run(
        "app.main:app",
        host=cfg.api_host,
        port=cfg.api_port,
        reload=True,
    )
