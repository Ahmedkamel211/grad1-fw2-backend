"""Scan job lifecycle REST API endpoints."""

from fastapi import APIRouter, HTTPException, Query, status

from app.core import database as db
from app.core.guardrails import TargetNotAllowedError, validate_target_url
from app.models.scan import ScanCreateRequest, ScanJobResponse, ScanResultResponse
from app.services.job_manager import create_and_schedule_scan
from app.services.recon_pipeline import run_recon_pipeline

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])


@router.post(
    "",
    response_model=ScanJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def start_scan(payload: ScanCreateRequest) -> ScanJobResponse:
    """Validate target scope and dispatch an async recon scan job."""
    try:
        normalized_target = validate_target_url(payload.target_url)
    except TargetNotAllowedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    # Preserve requested order while removing duplicate tool names.
    unique_tools = list(dict.fromkeys(payload.tools))

    return create_and_schedule_scan(
        target_url=normalized_target,
        tools=unique_tools,
        max_depth=payload.max_depth,
        max_requests=payload.max_requests,
        runner=run_recon_pipeline,
    )


@router.get("", response_model=list[ScanJobResponse])
async def list_scans(
    limit: int = Query(default=20, ge=1, le=200),
) -> list[ScanJobResponse]:
    """Return recent scan jobs ordered newest first."""
    return db.list_jobs(limit=limit)


@router.get("/{job_id}", response_model=ScanJobResponse)
async def get_scan_status(job_id: str) -> ScanJobResponse:
    """Return status metadata for a single scan job."""
    job = db.get_job(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan job {job_id!r} not found.",
        )
    return job


@router.get("/{job_id}/results", response_model=ScanResultResponse)
async def get_scan_results(job_id: str) -> ScanResultResponse:
    """Return normalized JSON results for a scan job."""
    result = db.get_job_result(job_id)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan job {job_id!r} not found.",
        )
    return result
