"""Asynchronous background job execution and lifecycle management."""

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any
from uuid import uuid4

from app.core import database as db
from app.models.scan import ScanJobResponse, ToolName

RunnerResult = tuple[dict[str, Any], list[str]]
RunnerFn = Callable[[str, list[ToolName], int, int], Awaitable[RunnerResult]]

_active_tasks: set[asyncio.Task[None]] = set()
_concurrency_limit = asyncio.Semaphore(2)


async def _placeholder_runner(
    target_url: str,
    tools: list[ToolName],
    max_depth: int,
    max_requests: int,
) -> RunnerResult:
    """Temporary M2 runner replaced by the full recon pipeline in M7."""
    await asyncio.sleep(0.2)
    result = {
        "target_url": target_url,
        "requested_tools": [t.value for t in tools],
        "limits": {"max_depth": max_depth, "max_requests": max_requests},
        "stage": "m2_placeholder",
        "open_ports": [],
        "endpoints": [],
        "alerts": [],
    }
    warnings = ["Recon pipeline not yet wired (planned for Milestone 7)."]
    return result, warnings


def create_and_schedule_scan(
    target_url: str,
    tools: list[ToolName],
    max_depth: int,
    max_requests: int,
    runner: RunnerFn | None = None,
) -> ScanJobResponse:
    """Persist a queued scan job and schedule it as a background task."""
    job_id = str(uuid4())
    job = db.create_job(
        job_id=job_id,
        target_url=target_url,
        tools=tools,
        max_depth=max_depth,
        max_requests=max_requests,
    )

    active_runner = runner if runner is not None else _placeholder_runner
    task = asyncio.create_task(
        _run_job(job_id, target_url, tools, max_depth, max_requests, active_runner),
        name=f"scan-{job_id[:8]}",
    )
    _active_tasks.add(task)
    task.add_done_callback(_active_tasks.discard)
    return job


async def _run_job(
    job_id: str,
    target_url: str,
    tools: list[ToolName],
    max_depth: int,
    max_requests: int,
    runner: RunnerFn,
) -> None:
    """Execute one scan job and persist its final state."""
    async with _concurrency_limit:
        db.mark_running(job_id)
        try:
            result, warnings = await runner(target_url, tools, max_depth, max_requests)
            db.mark_completed(job_id, result=result, warnings=warnings)
        except asyncio.CancelledError:
            db.mark_failed(job_id, error="Scan cancelled during server shutdown.")
            raise
        except Exception as exc:
            db.mark_failed(job_id, error=f"{type(exc).__name__}: {exc}")


async def cancel_all_jobs() -> None:
    """Cancel any in-flight scan jobs on graceful application shutdown."""
    if not _active_tasks:
        return
    for task in list(_active_tasks):
        task.cancel()
    await asyncio.gather(*_active_tasks, return_exceptions=True)
