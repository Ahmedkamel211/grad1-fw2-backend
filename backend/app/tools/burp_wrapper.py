"""Burp Suite integration stub/fallback for student lab environments.

Kali ships Burp Suite Community Edition, which has no built-in REST API.
This module keeps the FW2 tool contract intact without fabricating results
and documents the exact extension point for Burp Pro/Enterprise REST APIs.
"""

from typing import Any
from urllib.parse import urlsplit

import httpx

from app.core.config import get_settings
from app.core.guardrails import validate_target_url


def _is_loopback_url(url: str) -> bool:
    """Return True only when url points to a loopback interface."""
    parsed = urlsplit(url)
    return parsed.scheme in {"http", "https"} and (
        (parsed.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}
    )


async def run_burp_check(target_url: str) -> tuple[dict[str, Any], list[str]]:
    """Return Burp integration status or documented Community Edition fallback."""
    settings = get_settings()
    validated_url = validate_target_url(target_url)
    warnings: list[str] = []

    if not settings.burp_enabled:
        warnings.append(
            "Burp Suite integration is using the Community Edition fallback "
            "(BURP_ENABLED=false; no native REST API available). No findings collected."
        )
        return {
            "status": "stub_fallback",
            "mode": "community_edition_fallback",
            "target_url": validated_url,
            "proxy_url": settings.burp_proxy_url or None,
            "alerts": [],
            "todo": (
                "If Burp Suite Pro/Enterprise or a local REST API extension is "
                "installed, set BURP_ENABLED=true and BURP_API_URL in .env."
            ),
        }, warnings

    api_url = settings.burp_api_url.strip().rstrip("/")
    if not api_url:
        warnings.append(
            "BURP_ENABLED=true but BURP_API_URL is empty. Returning empty fallback."
        )
        return {
            "status": "misconfigured",
            "mode": "rest_api",
            "target_url": validated_url,
            "alerts": [],
        }, warnings

    if not _is_loopback_url(api_url):
        warnings.append(
            f"Refusing non-loopback BURP_API_URL={api_url!r}; use 127.0.0.1."
        )
        return {
            "status": "blocked_config",
            "mode": "rest_api",
            "target_url": validated_url,
            "alerts": [],
        }, warnings

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(5.0)) as client:
            resp = await client.get(api_url)
        # TODO: Once a Burp REST API edition is available in the lab, wire
        # issue export polling here and normalize findings into the same schema
        # used by zap_wrapper.normalize_zap_alerts().
        warnings.append(
            f"Burp API responded with HTTP {resp.status_code}, but REST issue "
            "polling is not yet implemented for this edition (no findings collected)."
        )
        return {
            "status": "not_implemented",
            "mode": "rest_api",
            "api_url": api_url,
            "http_status": resp.status_code,
            "alerts": [],
        }, warnings
    except httpx.HTTPError as exc:
        warnings.append(f"Burp API unreachable at {api_url}: {type(exc).__name__}")
        return {
            "status": "unavailable",
            "mode": "rest_api",
            "api_url": api_url,
            "alerts": [],
        }, warnings
