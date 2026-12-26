"""Health check endpoint."""

import shutil

from fastapi import APIRouter

from app.core.config import get_settings
from app.models.health import HealthResponse

router = APIRouter(tags=["system"])


@router.get("/health", response_model=HealthResponse)
async def health_check() -> HealthResponse:
    """Return service status, allowlist scope, and local tool availability."""
    settings = get_settings()
    nmap_found = shutil.which(settings.nmap_binary) is not None
    zap_status = "enabled" if settings.zap_enabled else "disabled"
    burp_status = "enabled" if settings.burp_enabled else "stub_fallback"

    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        version=settings.app_version,
        api_host=settings.api_host,
        api_port=settings.api_port,
        allowed_targets=settings.allowed_targets,
        tools={
            "nmap": "available" if nmap_found else "missing",
            "zap": zap_status,
            "burp": burp_status,
        },
    )
