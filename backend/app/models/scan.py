"""Pydantic schemas for recon scan jobs and lifecycle responses."""

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ScanStatus(str, Enum):
    """Lifecycle states for an asynchronous recon scan job."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ToolName(str, Enum):
    """Supported FW2 reconnaissance modules."""

    CRAWLER = "crawler"
    NMAP = "nmap"
    ZAP = "zap"
    BURP = "burp"


class ScanCreateRequest(BaseModel):
    """Request body for starting a new recon scan job."""

    model_config = ConfigDict(extra="forbid")

    target_url: str = Field(
        ...,
        min_length=1,
        max_length=512,
        examples=["http://127.0.0.1:8080"],
    )
    tools: list[ToolName] = Field(
        default_factory=lambda: [
            ToolName.CRAWLER,
            ToolName.NMAP,
            ToolName.ZAP,
            ToolName.BURP,
        ],
        min_length=1,
    )
    max_depth: int = Field(default=2, ge=0, le=5)
    max_requests: int = Field(default=40, ge=1, le=200)


class ScanJobResponse(BaseModel):
    """Job status metadata returned on create, list, and status queries."""

    model_config = ConfigDict(extra="forbid")

    job_id: str
    target_url: str
    status: ScanStatus
    requested_tools: list[ToolName]
    max_depth: int
    max_requests: int
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error: str | None = None
    warnings: list[str] = Field(default_factory=list)


class ScanResultResponse(BaseModel):
    """Normalized recon result payload for a scan job."""

    model_config = ConfigDict(extra="forbid")

    job_id: str
    target_url: str
    status: ScanStatus
    created_at: datetime
    finished_at: datetime | None = None
    error: str | None = None
    warnings: list[str] = Field(default_factory=list)
    result: dict[str, Any] | None = None
