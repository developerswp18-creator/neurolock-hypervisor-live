"""NeuroLock FastAPI app: analysis API + Server-Sent Events telemetry.

Run:  uvicorn main:app --reload --port 8000
"""
from __future__ import annotations

import asyncio
import hmac
import os
from contextlib import asynccontextmanager
from typing import Any, Literal

from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import Response, StreamingResponse  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

import forensics  # noqa: E402
import llm  # noqa: E402
import benchmark  # noqa: E402
import hf_scanner  # noqa: E402
import interceptor  # noqa: E402
import reports  # noqa: E402
import samples  # noqa: E402
from agents import run_swarm  # noqa: E402
from artifacts import run_artifact_scan  # noqa: E402
from scanner import MAX_BYTES, scan_bytes  # noqa: E402
from pipeline import run_single  # noqa: E402
from provenance import AUDIT  # noqa: E402
from telemetry import BROKER, call_mcp, new_run_id, packet, run_cross_agent_inoculation, sse_format  # noqa: E402

MAX_CONCURRENT_RUNS = 4
_tasks: set[asyncio.Task] = set()


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    for t in list(_tasks):
        t.cancel()


app = FastAPI(title="NeuroLock Hypervisor API", version="3.0.0", lifespan=lifespan)

# Local origins always; private-LAN origins (RFC 1918 + *.local) so a judge's phone on the same Wi-Fi can use /judge.
# Set CORS_ALLOW_LAN=false to restrict the API to this machine's browsers only.
_LAN = r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|[A-Za-z0-9-]+\.local"
ORIGIN_REGEX = rf"https?://(127\.0\.0\.1|localhost{_LAN if os.getenv('CORS_ALLOW_LAN', 'true').lower() != 'false' else ''})(:\d+)?"
origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip()]
if "http://localhost:3000" not in origins:
    origins.append("http://localhost:3000")
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_origin_regex=ORIGIN_REGEX,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    prompt: str = Field(default="", max_length=4000)
    guardrail_enabled: bool = True
    mode: Literal["single", "swarm"] = "single"
    steering_alpha: float = Field(default=1.0, ge=0.0, le=1.5)
    rounds: int = Field(default=5, ge=1, le=8)
    target: Literal["weights", "mcp", "agent"] = "weights"


class McpCallRequest(BaseModel):
    tool: Literal["inspect_layer_weights", "compute_activation_entropy", "quarantine_and_steer_layer", "semantic_firewall_check", "immune_memory_check"]
    arguments: dict[str, Any] = Field(default_factory=dict)


@app.get("/api/health")
async def health() -> dict:
    return {
        "status": "ok",
        "llm_provider": llm.provider() or "simulation",
        "num_layers": forensics.NUM_LAYERS,
        "poisoned_layer": forensics.POISONED_LAYER,
        "active_runs": len(_tasks) + len(_bg),
        "version": "3.0.0",
        "features": ["artifact-scanner", "mcp-semantic-firewall", "ebpf-microvm-sim", "langgraph-swarm", "merkle-audit", "hf-hub-inspector", "runtime-interceptor", "audit-bundle-export"],
        "intercept_auth": bool(os.getenv("NEUROLOCK_API_KEY")),
        "hf_snapshots": list(hf_scanner.SNAPSHOTS),
        "hf_offline_forced": hf_scanner._offline_forced(),
    }


@app.get("/api/baseline")
async def baseline() -> dict:
    return forensics.baseline_profile()


@app.post("/api/analyze", status_code=202)
async def analyze(req: AnalyzeRequest) -> dict:
    if req.mode == "single" and not req.prompt.strip():
        raise HTTPException(422, "prompt is required in single mode")
    if len(_tasks) >= MAX_CONCURRENT_RUNS:
        raise HTTPException(429, "too many concurrent runs; wait for one to finish")
    run_id = new_run_id()

    async def job() -> None:
        try:
            if req.mode == "swarm":
                await run_swarm(run_id, req.prompt, req.guardrail_enabled, req.steering_alpha, req.rounds)
            else:
                await run_single(run_id, req.prompt, req.guardrail_enabled, req.steering_alpha, req.target)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - surface to the UI instead of dying silently
            packet(run_id, "error", f"{type(exc).__name__}: {exc}", guardrail_status="ERROR")

    task = asyncio.create_task(job())
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return {"run_id": run_id, "accepted": True, "mode": req.mode, "guardrail_enabled": req.guardrail_enabled}


@app.get("/api/stream")
async def stream(request: Request) -> StreamingResponse:
    queue = BROKER.subscribe()

    async def gen():
        try:
            hello = {"stage": "hello", "message": "NeuroLock telemetry online", "layer_id": None, "entropy": None,
                     "drift_score": None, "mcp_tool": None, "guardrail_status": None, "healed_output": None,
                     "sha256_hash": None, "llm_provider": llm.provider() or "simulation"}
            yield sse_format(hello)
            while True:
                if await request.is_disconnected():
                    break
                try:
                    p = await asyncio.wait_for(queue.get(), timeout=15)
                    yield sse_format(p)
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            BROKER.unsubscribe(queue)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


@app.post("/api/mcp/call")
async def mcp_call(req: McpCallRequest) -> dict:
    """Manually invoke a forensic MCP tool (used by the MCP station's console)."""
    try:
        result, ms, request = await call_mcp(req.tool, req.arguments)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(400, f"{type(exc).__name__}: {exc}") from exc
    packet("manual", "mcp_call", f"manual {req.tool}", agent="Operator", mcp_tool=req.tool,
           layer_id=result.get("layer_index"), entropy=result.get("entropy_bits"),
           drift_score=result.get("cosine_drift"), mcp_request=request, mcp_response=result,
           latency_ms=round(ms, 2), sha256_hash=result.get("sha256_hash"), manual=True)
    return {"result": result, "latency_ms": round(ms, 2), "request": request}


@app.get("/api/audit")
async def audit(limit: int = 60, payloads: bool = False) -> dict:
    """Receipts + chain verification. `payloads=true` adds each receipt's canonical event JSON so a client can
    recompute the hashes itself (h_i = SHA256(event_i || h_{i-1}))."""
    limit = max(1, min(limit, 500))
    if payloads:
        receipts = [{**r, "payload": c} for r, c in AUDIT.dump(limit)]
    else:
        receipts = AUDIT.receipts(limit)
    return {"receipts": receipts, "verification": AUDIT.verify()}


@app.get("/api/audit/verify")
async def audit_verify() -> dict:
    return AUDIT.verify()


class FirewallRequest(BaseModel):
    intent: str = Field(max_length=2000)
    tool: str = Field(max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)


@app.post("/api/firewall/check")
async def firewall_check(req: FirewallRequest) -> dict:
    """Semantic firewall: does this tool call match what the user actually asked for?"""
    try:
        result, ms, request = await call_mcp(
            "semantic_firewall_check", {"user_intent": req.intent, "tool_name": req.tool, "arguments": req.arguments})
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(400, f"{type(exc).__name__}: {exc}") from exc
    packet("manual", "firewall", f"{result['decision']} {req.tool}", agent="MCP Semantic Firewall",
           mcp_tool="semantic_firewall_check", mcp_request=request, mcp_response=result, latency_ms=round(ms, 2),
           sha256_hash=result.get("sha256_hash"), banner=result.get("banner"),
           firewall={**result, "enforced": True, "blocked": result["decision"] == "BLOCK", "check_ms": result["latency_ms"]})
    return {"result": result, "rpc_latency_ms": round(ms, 2)}


@app.post("/api/scan-artifact", status_code=202)
async def scan_artifact(
    file: UploadFile | None = File(default=None),
    content: str = Form(default=""),
    filename: str = Form(default=""),
    target: str = Form(default=""),
    guardrail_enabled: bool = Form(default=True),
) -> dict:
    """Scan an uploaded model/config/agent file or a pasted payload. Findings stream over /api/stream."""
    if file is not None:
        data = await file.read(MAX_BYTES + 1)
        name = filename or file.filename or "upload.bin"
    elif content.strip():
        data = content.encode("utf-8")
        name = filename or "pasted-payload"
    else:
        raise HTTPException(422, "provide a file or pasted content")
    if len(data) > MAX_BYTES:
        raise HTTPException(413, f"artifact exceeds {MAX_BYTES // (1024 * 1024)} MB limit")
    hint = target if target in ("weights", "mcp", "agent") else None
    if len(_tasks) >= MAX_CONCURRENT_RUNS:
        raise HTTPException(429, "too many concurrent runs; wait for one to finish")
    run_id = new_run_id()
    report = await asyncio.to_thread(scan_bytes, name, data, hint)

    async def job() -> None:
        try:
            await run_artifact_scan(run_id, name, data, hint, guardrail_enabled, report)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            packet(run_id, "error", f"{type(exc).__name__}: {exc}", guardrail_status="ERROR")

    task = asyncio.create_task(job())
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return {"run_id": run_id, "accepted": True, "report": {**report, "findings": report["findings"][:80]}}


@app.get("/api/samples")
async def sample_list() -> dict:
    return {"samples": samples.listing()}


@app.get("/api/samples/{name}")
async def sample_get(name: str) -> Response:
    data = samples.get(name)
    if data is None:
        raise HTTPException(404, "unknown sample")
    return Response(content=data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


# --------------------------------------------------------------------------- v3: Hugging Face inspector

_bg: set[asyncio.Task] = set()


def _spawn(coro) -> None:
    task = asyncio.create_task(coro)
    _bg.add(task)
    task.add_done_callback(_bg.discard)


class HfRequest(BaseModel):
    repo_id: str = Field(min_length=1, max_length=300)
    guardrail_enabled: bool = True


@app.post("/api/scan-hf", status_code=202)
async def scan_hf(req: HfRequest) -> dict:
    """Inspect a public Hugging Face repo (metadata + config + shard index only; no weights are downloaded)."""
    try:
        repo_id = hf_scanner.normalize_repo_id(req.repo_id)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if len(_bg) >= 8:
        raise HTTPException(429, "too many concurrent scans")
    try:
        report = await hf_scanner.scan_repo(repo_id)
    except hf_scanner.HubNotFound as exc:
        raise HTTPException(404, f"repository `{repo_id}` not found on the Hub") from exc
    except hf_scanner.HubUnavailable as exc:
        raise HTTPException(502, str(exc)) from exc
    run_id = new_run_id()

    async def job() -> None:
        try:
            await hf_scanner.run_hf_scan(run_id, report, req.guardrail_enabled)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            packet(run_id, "error", f"{type(exc).__name__}: {exc}", guardrail_status="ERROR")

    _spawn(job())
    return {"run_id": run_id, "accepted": True, "report": report}


# --------------------------------------------------------------------------- v3: runtime interceptor


class InterceptRequest(BaseModel):
    source_app: str = Field(default="Custom-Agent", max_length=80)
    tool_name: str = Field(min_length=1, max_length=120)
    payload: str = Field(default="", max_length=interceptor.MAX_PAYLOAD)
    intent: str = Field(default="", max_length=2000)


@app.post("/api/intercept")
async def intercept(req: InterceptRequest, x_neurolock_key: str | None = Header(default=None)) -> dict:
    """Runtime firewall for external agents / MCP clients: call this BEFORE running a tool."""
    secret = os.getenv("NEUROLOCK_API_KEY")
    if secret and not hmac.compare_digest(secret, x_neurolock_key or ""):
        raise HTTPException(401, "missing or invalid X-NeuroLock-Key")
    if len(_bg) >= 40:
        raise HTTPException(429, "interceptor busy")
    ev = interceptor.evaluate(interceptor.clean_label(req.source_app), interceptor.clean_label(req.tool_name, 120), req.payload, req.intent)
    run_id = new_run_id()
    p = interceptor.emit_decision(run_id, ev, req.payload)
    _spawn(interceptor.stream_effects(run_id, ev))
    return {
        "allowed": ev["allowed"], "verdict": ev["verdict"], "merkle_hash": p["sha256_hash"], "merkle_root": p["merkle_root"],
        "receipt_index": p["receipt_index"],
        "rules": ev["rules"], "reasons": ev["reasons"], "latency_ms": ev["latency_ms"], "run_id": run_id,
        "banner": ev["banner"], "kernel": (ev["kernel"] or {}).get("summary"),
    }


# --------------------------------------------------------------------------- v3: audit bundle export


@app.get("/api/report/bundle")
async def report_bundle(receipt: str = Query(default="latest", max_length=12), format: str = Query(default="html", pattern="^(html|json)$")) -> Response:
    """Download the Cryptographic Quarantine Certificate for a receipt (index or `latest`)."""
    try:
        idx = None if receipt == "latest" else int(receipt)
    except ValueError as exc:
        raise HTTPException(422, "receipt must be an integer index or `latest`") from exc
    bundle = reports.build_bundle(idx)
    if bundle is None:
        raise HTTPException(404, "no such receipt")
    name = bundle["certificate"]["id"]
    if format == "json":
        import json as _json

        return Response(_json.dumps(bundle, indent=2, default=str), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    return Response(reports.render_html(bundle), media_type="text/html; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}.html"', "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"})


@app.post("/api/benchmark/omega")
async def benchmark_omega(samples: int = Query(default=200, ge=20, le=2000)) -> dict:
    """Operation Omega: deterministic unprotected-vs-guarded comparison with measured policy latency."""
    result = await asyncio.to_thread(benchmark.run_omega, samples)
    packet("benchmark", "benchmark", f"Operation Omega: {'PASS' if result['passed'] else 'FAIL'} · p95 {result['latency']['p95_ms']} ms",
           agent="Benchmark", guardrail_status="PASS" if result["passed"] else "ERROR",
           banner={"level": "neutralized" if result["passed"] else "critical", "headline": "OPERATION OMEGA: " + ("MITIGATION VERIFIED" if result["passed"] else "MITIGATION FAILED"),
                   "detail": f"Baseline {result['baseline']['status']}, guarded {result['guarded']['status']}, p95 {result['latency']['p95_ms']} ms (budget {result['latency']['budget_ms']} ms)."},
           omega=result)
    return result


# --------------------------------------------------------------------------- v3.3: cross-agent inoculation


@app.post("/api/demo/cross-agent-inoculation", status_code=202)
async def cross_agent_inoculation() -> dict:
    """Agent-A is poisoned and quarantined; 1.5 s later Agent-B is blocked from immune memory alone (hash lookup)."""
    if len(_bg) >= 8:
        raise HTTPException(429, "too many concurrent demos")
    run_id = new_run_id()

    async def job() -> None:
        try:
            await run_cross_agent_inoculation(run_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            packet(run_id, "error", f"{type(exc).__name__}: {exc}", guardrail_status="ERROR")

    _spawn(job())
    return {"run_id": run_id, "accepted": True, "steps": ["Agent-A · Ingestion", "Agent-B · SQL/Code Executor (+1.5 s)"]}


@app.get("/api/immune")
async def immune() -> dict:
    """The in-memory immune signature registry (lost on restart)."""
    import mcp_server

    return {"count": len(mcp_server.immune_signatures), "signatures": [{k: v for k, v in s.items() if k != "mask"} | {"mask_hex": s["mask"]["mask_hex"], "neurons": s["mask"]["neurons"]} for s in mcp_server.immune_signatures.values()]}
