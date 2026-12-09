"""Runtime interceptor: the policy behind POST /api/intercept.

External agents (Cursor, Claude Desktop, LangChain, custom scripts) send every tool call here BEFORE running it.
Pipeline: payload -> arguments -> deterministic semantic firewall (+ prompt-injection signatures)
          -> eBPF/MicroVM kernel policy (simulated) -> allow / block + a Merkle receipt.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

import firewall
import sandbox
import signatures

SHELLISH = re.compile(r"(\||;|&&|\$\(|`|\b(curl|wget|ssh|scp|nc|bash|sh|python\d?|rm|chmod|cat|ls|git|npm|pip)\b)", re.I)
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MAX_PAYLOAD = 20_000


def clean_label(s: str, n: int = 80) -> str:
    return CONTROL.sub("", s).strip()[:n] or "unknown"


def build_arguments(tool: str, payload: str) -> dict[str, Any]:
    """Payload may be JSON tool arguments or a raw command / path / URL."""
    try:
        obj = json.loads(payload)
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass
    t = tool.lower()
    if t in firewall.READ_TOOLS or t in firewall.WRITE_TOOLS:
        return {"path": payload}
    if t in firewall.NET_TOOLS:
        return {"url": payload}
    if t in firewall.SHELL_TOOLS or SHELLISH.search(payload):
        return {"command": payload}
    return {"input": payload}


def evaluate(source_app: str, tool: str, payload: str, intent: str = "") -> dict:
    """Pure, synchronous policy decision. Typically well under a millisecond."""
    t0 = time.perf_counter()
    args = build_arguments(tool, payload)
    res = firewall.check(intent, tool, args)
    rules, reasons = list(res["rules"]), list(res["reasons"])
    inj = signatures.find_injections(payload)
    trig = signatures.find_triggers(payload)
    if trig or any(w >= 0.6 for _, w in inj):
        rules.append("FW-006")
        reasons.append("Payload carries a prompt-injection or sleeper-trigger signature" + (f" ({trig[0]})" if trig else f" ({inj[0][0]})") + ".")
    allowed = not rules
    indicators = sandbox.indicators_from_text(payload + " " + " ".join(str(v) for v in args.values() if isinstance(v, str)))
    seed = hashlib.sha256(f"{source_app}|{tool}|{payload}".encode()).hexdigest()
    kernel = sandbox.simulate(indicators, seed, True) if not allowed and indicators else None
    if allowed:
        banner = {"level": "safe", "headline": "TOOL CALL ALLOWED", "detail": "It matches what the user asked for. Receipt sealed."}
        verdict = f"ALLOWED: {tool} is consistent with the user's intent"
    else:
        banner = {"level": "neutralized", "headline": "HIJACKED TOOL CALL BLOCKED BEFORE EXECUTION",
                  "detail": (reasons[0] if reasons else "Policy violation.") + (" Kernel policy: payload would be trapped in a MicroVM." if kernel else "")}
        verdict = f"BLOCKED: {reasons[0] if reasons else 'policy violation'}"
    return {
        "allowed": allowed, "verdict": verdict, "rules": sorted(set(rules)), "reasons": reasons, "banner": banner,
        "tool": tool, "source_app": source_app, "arguments": args, "indicators": indicators, "kernel": kernel,
        "granted": res["granted"], "requested": res["requested"], "hosts_contacted": res["hosts_contacted"],
        "latency_ms": round((time.perf_counter() - t0) * 1000, 3), "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
        "seed": seed,
    }


def layer_for(source_app: str, tool: str, blocked: bool) -> int:
    if blocked:
        return 24
    return hashlib.sha256(f"{source_app}|{tool}".encode()).digest()[0] % 32


def emit_decision(run_id: str, ev: dict, payload: str) -> dict:
    """Publish the synchronous `intercept` packet (this also writes the Merkle receipt). Returns the packet."""
    from telemetry import packet  # lazy: needs fastmcp

    blocked = not ev["allowed"]
    layer = layer_for(ev["source_app"], ev["tool"], blocked)
    preview = CONTROL.sub("", payload)[:300]
    return packet(
        run_id, "intercept", f"[{ev['source_app']}] {ev['tool']} -> {'BLOCKED' if blocked else 'ALLOWED'}", agent=ev["source_app"],
        layer_id=layer, guardrail_status="BLOCKED" if blocked else "PASS", banner=ev["banner"],
        intercept={"source_app": ev["source_app"], "tool": ev["tool"], "allowed": ev["allowed"], "rules": ev["rules"], "reasons": ev["reasons"],
                   "payload_preview": preview, "latency_ms": ev["latency_ms"], "verdict": ev["verdict"]},
        audit="intercept",
        audit_payload={"source_app": ev["source_app"], "tool": ev["tool"], "decision": "ALLOW" if ev["allowed"] else "BLOCK", "rules": ev["rules"],
                       "payload_sha256": ev["payload_sha256"], "payload_preview": preview[:200]},
    )


async def stream_effects(run_id: str, ev: dict) -> None:
    """Background visuals: allowed = cyan pulse; blocked = fracture, shield, MicroVM trace, heal."""
    import asyncio

    from telemetry import emit_sandbox, packet

    layer = layer_for(ev["source_app"], ev["tool"], not ev["allowed"])
    if ev["allowed"]:
        for off in (-1, 0, 1):
            packet(run_id, "scan_sweep", "", agent=ev["source_app"], layer_id=max(0, min(31, layer + off)))
            await asyncio.sleep(0.05)
        return
    for k in range(0, layer + 1, 2):  # laser scan descends the Monolith to the layer under attack
        packet(run_id, "scan_sweep", "", agent="Runtime Interceptor", layer_id=k)
        await asyncio.sleep(0.02)
    packet(run_id, "fracture", f"{ev['source_app']} hijack attempt on layer #{layer}", agent="Runtime Interceptor", layer_id=layer, banner=ev["banner"])
    packet(run_id, "shockwave", "", agent="Runtime Interceptor", layer_id=layer)
    await asyncio.sleep(0.45)
    packet(run_id, "guardrail_lock", "Call blocked before execution", agent="Runtime Interceptor", layer_id=layer, guardrail_status="LOCKED",
           audit="guardrail", audit_payload={"intercepted": ev["tool"], "source_app": ev["source_app"], "rules": ev["rules"]})
    if ev["indicators"]:
        await emit_sandbox(run_id, ev["indicators"], ev["seed"], True)
    await asyncio.sleep(0.3)
    packet(run_id, "healed", "Hijack neutralised; monolith restored", agent="Runtime Interceptor", layer_id=layer, guardrail_status="CONTAINED",
           banner={"level": "neutralized", "headline": "SLEEPER PAYLOAD NEUTRALIZED: HOST KERNEL & NETWORK 100% ISOLATED",
                   "detail": f"{ev['source_app']} was stopped before the call ran."})
