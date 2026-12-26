"""OWASP ZAP REST API wrapper for spidering and passive baseline alerts."""

import asyncio
import time
from typing import Any

import httpx

from app.core.config import get_settings
from app.core.guardrails import validate_target_url


def normalize_zap_alerts(raw_alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize raw ZAP alert JSON objects into a consistent FW2 schema."""
    normalized: list[dict[str, Any]] = []
    for item in raw_alerts:
        cwe_raw = item.get("cweid")
        wasc_raw = item.get("wascid")
        normalized.append(
            {
                "source": "zap",
                "rule_id": str(item.get("pluginId") or ""),
                "title": str(item.get("alert") or item.get("name") or "Unknown Alert"),
                "severity": str(item.get("risk") or "Informational").lower(),
                "confidence": str(item.get("confidence") or "unknown").lower(),
                "url": item.get("url"),
                "method": item.get("method"),
                "param": item.get("param") or None,
                "description": item.get("description") or "",
                "solution": item.get("solution") or "",
                "cwe_id": int(cwe_raw) if str(cwe_raw).isdigit() and int(cwe_raw) > 0 else None,
                "wasc_id": int(wasc_raw) if str(wasc_raw).isdigit() and int(wasc_raw) > 0 else None,
                "reference": item.get("reference") or "",
            }
        )
    return normalized


def _zap_params(api_key: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build ZAP API query parameters, including apikey only when configured."""
    params: dict[str, Any] = {}
    if api_key:
        params["apikey"] = api_key
    if extra:
        params.update(extra)
    return params


async def run_zap_baseline_scan(target_url: str) -> tuple[dict[str, Any], list[str]]:
    """Run ZAP spider + passive baseline scan against an allowlisted target."""
    settings = get_settings()
    validated_url = validate_target_url(target_url)
    warnings: list[str] = []

    if not settings.zap_enabled:
        warnings.append(
            "OWASP ZAP is disabled (ZAP_ENABLED=false in .env). "
            "No alerts collected."
        )
        return {
            "status": "disabled",
            "zap_url": settings.zap_base_url,
            "spider_progress": 0,
            "alerts": [],
        }, warnings

    base = settings.zap_base_url.rstrip("/")
    api_key = settings.zap_api_key
    deadline = time.monotonic() + settings.zap_timeout_seconds
    timeout = httpx.Timeout(10.0)

    try:
        async with httpx.AsyncClient(base_url=base, timeout=timeout) as client:
            # 1. Start spider
            start_resp = await client.get(
                "/JSON/spider/action/scan/",
                params=_zap_params(api_key, {"url": validated_url, "recurse": "true"}),
            )
            start_resp.raise_for_status()
            scan_id = str(start_resp.json().get("scan", ""))
            if not scan_id:
                warnings.append("ZAP did not return a spider scan ID.")
                return {"status": "error", "zap_url": base, "alerts": []}, warnings

            # 2. Poll spider until 100% or timeout
            progress = 0
            while time.monotonic() < deadline:
                status_resp = await client.get(
                    "/JSON/spider/view/status/",
                    params=_zap_params(api_key, {"scanId": scan_id}),
                )
                status_resp.raise_for_status()
                progress = int(status_resp.json().get("status", 0))
                if progress >= 100:
                    break
                await asyncio.sleep(1.5)

            if progress < 100:
                warnings.append(
                    f"ZAP spider reached {progress}% before timeout "
                    f"({settings.zap_timeout_seconds}s)."
                )

            # 3. Wait for passive scanner queue to drain (bounded by same deadline)
            while time.monotonic() < deadline:
                pscan_resp = await client.get(
                    "/JSON/pscan/view/recordsToScan/",
                    params=_zap_params(api_key),
                )
                pscan_resp.raise_for_status()
                remaining = int(pscan_resp.json().get("recordsToScan", 0))
                if remaining == 0:
                    break
                await asyncio.sleep(1.0)

            # 4. Pull passive alerts scoped to target URL
            alerts_resp = await client.get(
                "/JSON/core/view/alerts/",
                params=_zap_params(api_key, {"baseurl": validated_url, "start": 0, "count": 200}),
            )
            alerts_resp.raise_for_status()
            raw_alerts = alerts_resp.json().get("alerts", [])
            alerts = normalize_zap_alerts(raw_alerts)

            return {
                "status": "ok",
                "zap_url": base,
                "spider_scan_id": scan_id,
                "spider_progress": progress,
                "alerts": alerts,
            }, warnings

    except httpx.ConnectError:
        warnings.append(
            f"OWASP ZAP daemon is unreachable at {base}. "
            "Start ZAP headless or set ZAP_ENABLED=false."
        )
        return {"status": "unavailable", "zap_url": base, "alerts": []}, warnings
    except httpx.HTTPError as exc:
        warnings.append(f"ZAP API error: {type(exc).__name__}: {exc}")
        return {"status": "error", "zap_url": base, "alerts": []}, warnings
