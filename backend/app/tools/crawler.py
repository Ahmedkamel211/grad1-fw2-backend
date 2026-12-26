"""Bounded, same-origin asynchronous web crawler using httpx."""

import asyncio
from collections import deque
from typing import Any

import httpx

from app.core.config import get_settings
from app.core.guardrails import validate_target_url
from app.tools.crawler_parser import (
    extract_query_params,
    normalize_discovered_url,
    parse_html_document,
)

INTERESTING_HEADERS = (
    "server",
    "x-powered-by",
    "content-type",
    "x-frame-options",
    "content-security-policy",
    "x-content-type-options",
    "strict-transport-security",
    "referrer-policy",
    "permissions-policy",
)
MAX_BODY_BYTES = 512_000


def _collect_cookie_metadata(response: httpx.Response) -> list[dict[str, Any]]:
    """Extract cookie names and security flags without storing secret values."""
    items: list[dict[str, Any]] = []
    for raw_header in response.headers.get_list("set-cookie"):
        parts = [p.strip() for p in raw_header.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        flags_lower = {p.lower().split("=", 1)[0] for p in parts[1:]}
        samesite = None
        for p in parts[1:]:
            if p.lower().startswith("samesite="):
                samesite = p.split("=", 1)[1].strip()
        items.append(
            {
                "name": name,
                "secure": "secure" in flags_lower,
                "httponly": "httponly" in flags_lower,
                "samesite": samesite,
            }
        )
    return items


def _filter_headers(response: httpx.Response) -> dict[str, str]:
    """Keep a small subset of informative response headers."""
    result: dict[str, str] = {}
    for key in INTERESTING_HEADERS:
        value = response.headers.get(key)
        if value is not None:
            result[key] = value
    return result


async def crawl_target(
    target_url: str,
    max_depth: int | None = None,
    max_requests: int | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Run a bounded BFS inventory crawl against an allowlisted target URL."""
    settings = get_settings()
    seed_url = validate_target_url(target_url)

    depth_limit = settings.crawler_max_depth if max_depth is None else max_depth
    request_limit = settings.crawler_max_requests if max_requests is None else max_requests
    min_interval = 1.0 / settings.crawler_rate_limit_rps

    queue: deque[tuple[str, int]] = deque([(seed_url, 0)])
    visited: set[str] = {seed_url}
    endpoints: list[dict[str, Any]] = []
    forms: list[dict[str, Any]] = []
    assets: set[str] = set()
    tech_hints: set[str] = set()
    cookies_seen: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    requests_made = 0

    timeout = httpx.Timeout(settings.crawler_timeout_seconds)
    headers = {"User-Agent": f"Grad1-FW2-Inventory/{settings.app_version}"}

    async with httpx.AsyncClient(
        timeout=timeout,
        headers=headers,
        follow_redirects=False,
    ) as client:
        while queue and requests_made < request_limit:
            current_url, depth = queue.popleft()
            if requests_made > 0:
                await asyncio.sleep(min_interval)

            try:
                response = await client.get(current_url)
                requests_made += 1
            except httpx.HTTPError as exc:
                requests_made += 1
                warnings.append(f"Crawler request failed for {current_url}: {type(exc).__name__}")
                continue

            selected_headers = _filter_headers(response)
            content_type = response.headers.get("content-type", "")
            for cookie_info in _collect_cookie_metadata(response):
                cookies_seen[cookie_info["name"]] = cookie_info

            record: dict[str, Any] = {
                "url": current_url,
                "method": "GET",
                "status_code": response.status_code,
                "content_type": content_type.split(";", 1)[0].strip() if content_type else "",
                "query_params": extract_query_params(current_url),
                "depth": depth,
                "title": None,
                "headers": selected_headers,
            }

            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                next_url = normalize_discovered_url(current_url, location) if location else None
                record["redirect_to"] = next_url
                if next_url and depth < depth_limit and next_url not in visited:
                    visited.add(next_url)
                    queue.append((next_url, depth + 1))

            elif "html" in content_type.lower() and len(response.content) <= MAX_BODY_BYTES:
                parsed = parse_html_document(
                    current_url,
                    response.text,
                    dict(response.headers),
                )
                record["title"] = parsed["title"]
                tech_hints.update(parsed["tech_hints"])
                assets.update(parsed["assets"])
                forms.extend(parsed["forms"])

                if depth < depth_limit:
                    for link in parsed["links"]:
                        if link not in visited:
                            visited.add(link)
                            queue.append((link, depth + 1))

            endpoints.append(record)

    if queue:
        warnings.append(
            f"Crawler stopped at max_requests={request_limit}; {len(queue)} queued URLs skipped."
        )

    data = {
        "seed_url": seed_url,
        "requests_made": requests_made,
        "max_depth": depth_limit,
        "max_requests": request_limit,
        "endpoints": endpoints,
        "forms": forms,
        "assets": sorted(assets),
        "cookies": list(cookies_seen.values()),
        "tech_hints": sorted(tech_hints),
    }
    return data, warnings
