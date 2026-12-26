"""Orchestrates FW2 recon modules into a single normalized JSON surface map."""

import asyncio
from datetime import datetime, timezone
from typing import Any

from app.core.guardrails import extract_target_parts, validate_target_url
from app.models.scan import ToolName
from app.tools.burp_wrapper import run_burp_check
from app.tools.crawler import crawl_target
from app.tools.nmap_wrapper import run_nmap_scan
from app.tools.zap_wrapper import run_zap_baseline_scan


def _merge_technologies(
    crawler_hints: list[str],
    open_ports: list[dict[str, Any]],
) -> list[str]:
    """Combine crawler HTTP/HTML hints with Nmap service fingerprints."""
    merged = set(crawler_hints)
    for port in open_ports:
        product = port.get("product")
        version = port.get("version")
        if product:
            label = f"{product} {version}".strip() if version else str(product)
            merged.add(f"nmap-service: {label}")
    return sorted(merged)


def _collect_parameters(
    endpoints: list[dict[str, Any]],
    forms: list[dict[str, Any]],
) -> list[str]:
    """Return sorted unique parameter names from query strings and HTML forms."""
    params: set[str] = set()
    for ep in endpoints:
        params.update(ep.get("query_params") or [])
    for form in forms:
        for field in form.get("fields") or []:
            name = field.get("name")
            if name:
                params.add(str(name))
    return sorted(params)


async def run_recon_pipeline(
    target_url: str,
    tools: list[ToolName],
    max_depth: int,
    max_requests: int,
) -> tuple[dict[str, Any], list[str]]:
    """Run selected recon modules concurrently and normalize their output."""
    normalized_url = validate_target_url(target_url)
    scheme, host, port = extract_target_parts(normalized_url)

    task_map: dict[ToolName, asyncio.Task[tuple[dict[str, Any], list[str]]]] = {}
    for tool in tools:
        if tool == ToolName.CRAWLER:
            coro = crawl_target(
                normalized_url,
                max_depth=max_depth,
                max_requests=max_requests,
            )
        elif tool == ToolName.NMAP:
            coro = run_nmap_scan(normalized_url)
        elif tool == ToolName.ZAP:
            coro = run_zap_baseline_scan(normalized_url)
        elif tool == ToolName.BURP:
            coro = run_burp_check(normalized_url)
        else:
            continue
        task_map[tool] = asyncio.create_task(coro)

    raw_results = await asyncio.gather(*task_map.values(), return_exceptions=True)

    tool_status: dict[str, str] = {}
    warnings: list[str] = []
    endpoints: list[dict[str, Any]] = []
    forms: list[dict[str, Any]] = []
    assets: list[str] = []
    cookies: list[dict[str, Any]] = []
    crawler_hints: list[str] = []
    open_ports: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []

    for tool, outcome in zip(task_map.keys(), raw_results):
        if isinstance(outcome, Exception):
            tool_status[tool.value] = "error"
            warnings.append(f"{tool.value} raised {type(outcome).__name__}: {outcome}")
            continue

        data, tool_warnings = outcome
        warnings.extend(tool_warnings)

        if tool == ToolName.CRAWLER:
            tool_status["crawler"] = "ok"
            endpoints = data.get("endpoints") or []
            forms = data.get("forms") or []
            assets = data.get("assets") or []
            cookies = data.get("cookies") or []
            crawler_hints = data.get("tech_hints") or []
        elif tool == ToolName.NMAP:
            tool_status["nmap"] = str(data.get("status") or "ok")
            open_ports = data.get("open_ports") or []
        elif tool == ToolName.ZAP:
            tool_status["zap"] = str(data.get("status") or "ok")
            alerts.extend(data.get("alerts") or [])
        elif tool == ToolName.BURP:
            tool_status["burp"] = str(data.get("status") or "ok")
            alerts.extend(data.get("alerts") or [])

    technologies = _merge_technologies(crawler_hints, open_ports)
    parameters = _collect_parameters(endpoints, forms)

    surface_map: dict[str, Any] = {
        "schema_version": "1.0",
        "target": {
            "url": normalized_url,
            "scheme": scheme,
            "host": host,
            "port": port,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
        "tool_status": tool_status,
        "open_ports": open_ports,
        "technologies": technologies,
        "endpoints": endpoints,
        "parameters": parameters,
        "forms": forms,
        "assets": assets,
        "cookies": cookies,
        "alerts": alerts,
        "summary": {
            "open_port_count": len(open_ports),
            "endpoint_count": len(endpoints),
            "parameter_count": len(parameters),
            "form_count": len(forms),
            "alert_count": len(alerts),
            "warning_count": len(warnings),
        },
        "warnings": warnings,
    }
    return surface_map, warnings
