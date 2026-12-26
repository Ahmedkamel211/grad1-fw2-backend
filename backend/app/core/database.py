"""SQLite persistence layer for recon scan jobs and results."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator

from app.core.config import get_settings
from app.models.scan import ScanJobResponse, ScanResultResponse, ScanStatus, ToolName


def _utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _resolve_db_path(db_path: str | None = None) -> Path:
    """Resolve database path and ensure its parent directory exists."""
    target = Path(db_path if db_path is not None else get_settings().database_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


@contextmanager
def _connect(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    """Open a short-lived SQLite connection with row dict access."""
    conn = sqlite3.connect(_resolve_db_path(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | None = None) -> None:
    """Initialize SQLite schema and WAL mode if not already present."""
    with _connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_jobs (
                job_id TEXT PRIMARY KEY,
                target_url TEXT NOT NULL,
                status TEXT NOT NULL,
                requested_tools TEXT NOT NULL,
                max_depth INTEGER NOT NULL,
                max_requests INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                error TEXT,
                warnings TEXT NOT NULL DEFAULT '[]',
                result TEXT
            )
            """
        )


def _row_to_job(row: sqlite3.Row) -> ScanJobResponse:
    """Convert a SQLite row into a ScanJobResponse model."""
    return ScanJobResponse(
        job_id=row["job_id"],
        target_url=row["target_url"],
        status=ScanStatus(row["status"]),
        requested_tools=[ToolName(t) for t in json.loads(row["requested_tools"])],
        max_depth=row["max_depth"],
        max_requests=row["max_requests"],
        created_at=datetime.fromisoformat(row["created_at"]),
        started_at=(
            datetime.fromisoformat(row["started_at"]) if row["started_at"] else None
        ),
        finished_at=(
            datetime.fromisoformat(row["finished_at"]) if row["finished_at"] else None
        ),
        error=row["error"],
        warnings=json.loads(row["warnings"] or "[]"),
    )


def _row_to_result(row: sqlite3.Row) -> ScanResultResponse:
    """Convert a SQLite row into a ScanResultResponse model."""
    return ScanResultResponse(
        job_id=row["job_id"],
        target_url=row["target_url"],
        status=ScanStatus(row["status"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        finished_at=(
            datetime.fromisoformat(row["finished_at"]) if row["finished_at"] else None
        ),
        error=row["error"],
        warnings=json.loads(row["warnings"] or "[]"),
        result=json.loads(row["result"]) if row["result"] else None,
    )


def create_job(
    job_id: str,
    target_url: str,
    tools: list[ToolName],
    max_depth: int,
    max_requests: int,
    db_path: str | None = None,
) -> ScanJobResponse:
    """Insert a new scan job in queued status and return it."""
    created_at = _utc_now_iso()
    tools_json = json.dumps([t.value for t in tools])

    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO scan_jobs (
                job_id, target_url, status, requested_tools,
                max_depth, max_requests, created_at, warnings
            ) VALUES (?, ?, ?, ?, ?, ?, ?, '[]')
            """,
            (
                job_id,
                target_url,
                ScanStatus.QUEUED.value,
                tools_json,
                max_depth,
                max_requests,
                created_at,
            ),
        )
        row = conn.execute(
            "SELECT * FROM scan_jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
    return _row_to_job(row)


def mark_running(job_id: str, db_path: str | None = None) -> None:
    """Transition a scan job to running status."""
    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE scan_jobs SET status = ?, started_at = ? WHERE job_id = ?",
            (ScanStatus.RUNNING.value, _utc_now_iso(), job_id),
        )


def mark_completed(
    job_id: str,
    result: dict[str, Any],
    warnings: list[str] | None = None,
    db_path: str | None = None,
) -> None:
    """Store final result JSON and transition job to completed status."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE scan_jobs
            SET status = ?, finished_at = ?, warnings = ?, result = ?, error = NULL
            WHERE job_id = ?
            """,
            (
                ScanStatus.COMPLETED.value,
                _utc_now_iso(),
                json.dumps(warnings or []),
                json.dumps(result),
                job_id,
            ),
        )


def mark_failed(
    job_id: str,
    error: str,
    warnings: list[str] | None = None,
    db_path: str | None = None,
) -> None:
    """Record error message and transition job to failed status."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE scan_jobs
            SET status = ?, finished_at = ?, error = ?, warnings = ?
            WHERE job_id = ?
            """,
            (
                ScanStatus.FAILED.value,
                _utc_now_iso(),
                error,
                json.dumps(warnings or []),
                job_id,
            ),
        )


def get_job(job_id: str, db_path: str | None = None) -> ScanJobResponse | None:
    """Fetch job status metadata by job_id."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scan_jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
    return _row_to_job(row) if row else None


def get_job_result(
    job_id: str, db_path: str | None = None
) -> ScanResultResponse | None:
    """Fetch job result payload by job_id."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scan_jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
    return _row_to_result(row) if row else None


def list_jobs(limit: int = 50, db_path: str | None = None) -> list[ScanJobResponse]:
    """Return recent scan jobs ordered newest first."""
    safe_limit = max(1, min(limit, 200))
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scan_jobs ORDER BY created_at DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return [_row_to_job(row) for row in rows]
