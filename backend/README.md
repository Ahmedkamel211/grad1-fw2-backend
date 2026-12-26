# Grad 1 - FW2 Recon Automation Backend

Async FastAPI backend for Milestone FW2 (Backend API & Recon Automation).
Strictly scoped to isolated local lab targets (http://127.0.0.1:8080 DVWA and
http://127.0.0.1:3000 OWASP Juice Shop).

Scope note: FW2 only. LLM orchestration / PTT (FW3) and exploitation / PoC
validation (FW4) are intentionally out of scope.

## Safety Guardrails
- Binds strictly to loopback (127.0.0.1:8000); non-loopback API_HOST is rejected.
- Exact (scheme, hostname, port) allowlist returns HTTP 403 for out-of-scope URLs.
- Crawler enforces same-origin redirects, depth/request caps, timeout, and rate limiting.
- Cookie collector records metadata flags only (no raw session values).
- Nmap runs unprivileged single-port -sT -sV --version-light with timeout (no shell=True).
- No fake findings: disabled/unavailable ZAP or Burp Community return explicit warnings and empty alerts.

## Setup & Run
    cd /lab/backend
    source .venv/bin/activate
    uvicorn app.main:app --host 127.0.0.1 --port 8000

OpenAPI docs: http://127.0.0.1:8000/docs

## Run Tests
    cd /lab/backend
    source .venv/bin/activate
    python -m unittest discover -s tests -v

## Endpoints
- GET  /health - service status, allowlist, tool availability
- POST /api/v1/scans - validate target scope and queue async recon job (202 / 403)
- GET  /api/v1/scans - list recent scan jobs
- GET  /api/v1/scans/{job_id} - job status and timestamps
- GET  /api/v1/scans/{job_id}/results - normalized JSON attack-surface map (schema_version: 1.0)

## Sample Requests
    curl -s http://127.0.0.1:8000/health | python -m json.tool
    curl -i -X POST http://127.0.0.1:8000/api/v1/scans -H "Content-Type: application/json" -d '{"target_url":"https://example.com"}'
    curl -s -X POST http://127.0.0.1:8000/api/v1/scans -H "Content-Type: application/json" -d '{"target_url":"http://127.0.0.1:8080","tools":["crawler","nmap","zap","burp"],"max_depth":2,"max_requests":15}' | python -m json.tool

## Optional Tools (.env)
- OWASP ZAP: set ZAP_ENABLED=true, ZAP_BASE_URL=http://127.0.0.1:8081, and ZAP_API_KEY when ZAP daemon is installed locally.
- Burp Suite: Kali ships Community Edition (no native REST API). Default BURP_ENABLED=false returns status stub_fallback with empty alerts and a TODO in app/tools/burp_wrapper.py.

## FW3 / FW4 Handoff
- Poll GET /api/v1/scans/{job_id} until completed or failed, then read result from /results.
- Always check tool_status and warnings before assuming a tool found zero issues.
