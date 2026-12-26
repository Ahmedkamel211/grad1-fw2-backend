"""Pydantic schemas for service health reporting."""

from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):
    """Response schema returned by GET /health."""

    model_config = ConfigDict(extra="forbid")

    status: str
    app_name: str
    version: str
    api_host: str
    api_port: int
    allowed_targets: list[str]
    tools: dict[str, str]
