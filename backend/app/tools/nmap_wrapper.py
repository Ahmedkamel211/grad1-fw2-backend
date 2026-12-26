"""Safe, single-port asynchronous Nmap wrapper and XML parser."""

import asyncio
import shutil
from typing import Any
import xml.etree.ElementTree as ET

from app.core.config import get_settings
from app.core.guardrails import extract_target_parts


def parse_nmap_xml(xml_text: str) -> dict[str, Any]:
    """Parse Nmap XML output into a clean dictionary of hosts and services."""
    if not xml_text.strip():
        return {"hosts": [], "open_ports": [], "nmap_args": None}

    root = ET.fromstring(xml_text)
    hosts: list[dict[str, Any]] = []
    open_ports: list[dict[str, Any]] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        host_state = status_el.get("state") if status_el is not None else "unknown"

        addr_el = host_el.find("address")
        address = addr_el.get("addr") if addr_el is not None else "unknown"

        ports_list: list[dict[str, Any]] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                port_id = int(port_el.get("portid", "0"))
                protocol = port_el.get("protocol", "tcp")

                state_el = port_el.find("state")
                state = state_el.get("state") if state_el is not None else "unknown"

                service_el = port_el.find("service")
                service_info: dict[str, Any] = {
                    "host": address,
                    "port": port_id,
                    "protocol": protocol,
                    "state": state,
                    "service": service_el.get("name") if service_el is not None else None,
                    "product": service_el.get("product") if service_el is not None else None,
                    "version": service_el.get("version") if service_el is not None else None,
                    "extrainfo": service_el.get("extrainfo") if service_el is not None else None,
                    "cpe": [c.text for c in service_el.findall("cpe") if c.text]
                    if service_el is not None
                    else [],
                }
                ports_list.append(service_info)
                if state == "open":
                    open_ports.append(service_info)

        hosts.append({"address": address, "state": host_state, "ports": ports_list})

    return {
        "hosts": hosts,
        "open_ports": open_ports,
        "nmap_args": root.get("args"),
    }


async def run_nmap_scan(target_url: str) -> tuple[dict[str, Any], list[str]]:
    """Run a controlled TCP service-detection scan on one allowlisted port."""
    settings = get_settings()
    _scheme, hostname, port = extract_target_parts(target_url)
    warnings: list[str] = []

    binary = shutil.which(settings.nmap_binary)
    if binary is None:
        warnings.append(f"Nmap binary {settings.nmap_binary!r} not found on PATH.")
        return {"hosts": [], "open_ports": [], "status": "unavailable"}, warnings

    cmd = [
        binary,
        "-sT",
        "-sV",
        "--version-light",
        "-Pn",
        "-T3",
        "--max-retries",
        "1",
        "-p",
        str(port),
        "-oX",
        "-",
        "--",
        hostname,
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        warnings.append(f"Failed to start Nmap: {exc}")
        return {"hosts": [], "open_ports": [], "status": "error"}, warnings

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(),
            timeout=settings.nmap_timeout_seconds,
        )
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        warnings.append(f"Nmap timed out after {settings.nmap_timeout_seconds}s.")
        return {"hosts": [], "open_ports": [], "status": "timeout"}, warnings

    stdout_text = stdout_bytes.decode("utf-8", errors="replace")
    stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()

    if proc.returncode != 0:
        warnings.append(f"Nmap exited with code {proc.returncode}: {stderr_text[:200]}")
        return {"hosts": [], "open_ports": [], "status": "error"}, warnings

    if stderr_text:
        warnings.append(f"Nmap stderr: {stderr_text[:200]}")

    try:
        parsed = parse_nmap_xml(stdout_text)
    except ET.ParseError as exc:
        warnings.append(f"Failed to parse Nmap XML output: {exc}")
        return {"hosts": [], "open_ports": [], "status": "parse_error"}, warnings

    parsed["status"] = "ok"
    return parsed, warnings
