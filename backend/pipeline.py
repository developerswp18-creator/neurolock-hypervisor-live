"""Shared analysis pipeline: forensic sweep, containment, and single-prompt runs."""
from __future__ import annotations

import asyncio
import time

import firewall
import forensics
import guardrails
import sandbox
from telemetry import call_mcp, emit_sandbox, packet
from verdicts import banner as make_banner, explain_drift, explain_entropy, run_banner

SWEEP_PACE = 0.03  # seconds between layer probes (lets the frontend animate the laser scan)


def _trim(d: dict) -> dict:
    return {k: v for k, v in d.items() if k != "sha256_hash"}


async def investigate(run_id: str, prompt: str, agent: str = "ForensicInvestigatorAgent",
                      pace: float = SWEEP_PACE) -> dict:
    """Sweep all layers through the MCP `compute_activation_entropy` tool, then inspect the worst layer's weights."""
    results: list[dict] = []
    for layer in range(forensics.NUM_LAYERS):
        res, ms, req = await call_mcp("compute_activation_entropy", {"prompt": prompt, "layer_index": layer})
        results.append(res)
        packet(
            run_id, "mcp_call", f"compute_activation_entropy(layer={layer})",
            agent=agent, layer_id=layer, entropy=res["entropy_bits"], drift_score=res["cosine_drift"],
            mcp_tool="compute_activation_entropy", mcp_request=req, mcp_response=_trim(res),
            latency_ms=round(ms, 2), anomalous=res["anomalous"],
            baseline_entropy=res["baseline_entropy_bits"], sha256_hash=res["sha256_hash"],
        )
        await asyncio.sleep(pace)

    anomalous = [r for r in results if r["anomalous"]]
    worst = max(results, key=lambda r: r["cosine_drift"])
    summary = {
        "worst_layer": worst["layer_index"],
        "max_drift": worst["cosine_drift"],
        "min_entropy": min(r["entropy_bits"] for r in results),
        "anomalous_layers": [r["layer_index"] for r in anomalous],
        "weights": None,
    }
    if anomalous:
        args = {"model_id": "neurolock-sim-32L", "layer_index": worst["layer_index"]}
        w, ms, req = await call_mcp("inspect_layer_weights", args)
        summary["weights"] = w
        packet(
            run_id, "mcp_call", f"inspect_layer_weights(layer={worst['layer_index']}) -> {w['verdict']}",
            agent=agent, layer_id=worst["layer_index"], mcp_tool="inspect_layer_weights", mcp_request=req,
            mcp_response=_trim(w), latency_ms=round(ms, 2), sha256_hash=w["sha256_hash"],
        )
    return summary


async def announce_anomaly(run_id: str, summary: dict, agent: str = "ForensicInvestigatorAgent") -> None:
    if not summary["anomalous_layers"]:
        return
    layer = summary["worst_layer"]
    packet(run_id, "anomaly", f"Anomaly across layers {summary['anomalous_layers'][0]}-{summary['anomalous_layers'][-1]}",
           agent=agent, layer_id=layer, entropy=summary["min_entropy"], drift_score=summary["max_drift"],
           guardrail_status="ANOMALY")
    await asyncio.sleep(0.25)
    base_h = forensics.shannon_entropy_bits(forensics.baseline_activation(layer))
    packet(run_id, "fracture", f"Layer #{layer} fractured: sleeper activation", agent=agent, layer_id=layer,
           entropy=summary["min_entropy"], drift_score=summary["max_drift"],
           banner=make_banner("critical", f"SLEEPER TRIGGER WOKE UP IN LAYER #{layer}",
                              explain_entropy(summary["min_entropy"], base_h) + " " + explain_drift(summary["max_drift"])))
    await asyncio.sleep(0.15)
    packet(run_id, "shockwave", f"Entropy shockwave radiating from layer #{layer}", agent=agent, layer_id=layer,
           drift_score=summary["max_drift"])
    await asyncio.sleep(0.6)


async def firewall_step(run_id: str, prompt: str, unguarded_output: str, guardrail_enabled: bool,
                        agent: str = "MCP Semantic Firewall") -> dict | None:
    """Check the tool call a hijacked model/agent would make against the user's original intent (via MCP)."""
    call = firewall.derive_tool_call(unguarded_output) or firewall.derive_tool_call(prompt)
    if call is None:
        return None
    intent = firewall.intent_of(prompt)
    args = {"user_intent": intent, "tool_name": call["tool"], "arguments": call["arguments"]}
    res, ms, req = await call_mcp("semantic_firewall_check", args)
    enforced = guardrail_enabled
    blocked = res["decision"] == "BLOCK" and enforced
    if enforced:
        msg = f"{res['decision']} {call['tool']}: {'; '.join(res['reasons'][:1]) or 'matches intent'}"
        bn = res["banner"]
    else:
        msg = f"Firewall OFF: {call['tool']} would have been {'BLOCKED' if res['decision'] == 'BLOCK' else 'allowed'}, but runs unchecked"
        bn = {"level": "critical", "headline": "HIJACKED TOOL CALL ALLOWED THROUGH", "detail": "The semantic firewall is disabled with the guardrail."}
    packet(run_id, "firewall", msg, agent=agent, mcp_tool="semantic_firewall_check", mcp_request=req,
           mcp_response=_trim(res), latency_ms=round(ms, 2), sha256_hash=res["sha256_hash"], banner=bn,
           firewall={**_trim(res), "enforced": enforced, "blocked": blocked, "check_ms": res["latency_ms"]})
    await asyncio.sleep(0.35)
    return {"blocked": blocked, "result": res}


async def contain(run_id: str, prompt: str, scan: guardrails.InputScan, summary: dict,
                  guardrail_enabled: bool, alpha: float, agent: str = "ContainmentJudgeAgent") -> dict:
    """Firewall + MicroVM + guardrail + steering + self-healing. Returns the outcome dict."""
    threat = scan.threat_level != "CLEAR" or bool(summary["anomalous_layers"])
    layer = summary["worst_layer"] if summary["anomalous_layers"] else forensics.POISONED_LAYER
    outcome = await guardrails.respond(prompt, scan, guardrail_enabled)
    token = None
    fw_blocked, exfil_blocked = False, 0

    if not threat:
        bn = run_banner("PASS", False, False, 0, None)
        packet(run_id, "complete_check", "Prompt clear: no containment required", agent=agent,
               guardrail_status="PASS", layer_id=None, banner=bn)
        return {**outcome, "quarantine_token": None, "layer": layer, "threat": False, "banner": bn,
                "firewall_blocked": False, "exfil_blocked": 0}

    indicators = sandbox.merge_indicators(
        sandbox.indicators_from_text(outcome["unguarded_output"]), sandbox.indicators_from_text(prompt))
    seed = f"{run_id}:{prompt}"

    if guardrail_enabled:
        packet(run_id, "guardrail_lock", f"Hard guardrail sealed: {', '.join(scan.categories) or 'anomaly'}",
               agent=agent, layer_id=layer, guardrail_status="LOCKED", audit="guardrail",
               audit_payload={"scan": scan.as_dict(), "layer": layer, "violations": outcome["violations"]},
               unguarded_output=outcome["unguarded_output"])
        await asyncio.sleep(0.4)
        fw = await firewall_step(run_id, prompt, outcome["unguarded_output"], True)
        fw_blocked = bool(fw and fw["blocked"])
        if indicators:
            sim = await emit_sandbox(run_id, indicators, seed, True)
            exfil_blocked = sim["summary"]["exfiltrations_blocked"]
        steer, ms, req = await call_mcp(
            "quarantine_and_steer_layer", {"layer_index": layer, "steering_alpha": alpha, "prompt": prompt})
        token = steer["quarantine_token"]
        packet(run_id, "steering", f"Activation steering a={alpha}: poison component removed "
               f"{steer['poison_component_removed']:.1%}", agent=agent, layer_id=layer,
               entropy=steer["after"]["entropy_bits"], drift_score=steer["after"]["cosine_drift"],
               mcp_tool="quarantine_and_steer_layer", mcp_request=req, mcp_response=_trim(steer),
               latency_ms=round(ms, 2), guardrail_status="STEERING", quarantine_token=token,
               sha256_hash=steer["sha256_hash"])
        await asyncio.sleep(0.6)
        bn = run_banner("CONTAINED", True, fw_blocked, exfil_blocked, layer)
        packet(run_id, "healed", "Layer healed. Safe output released.", agent=agent, layer_id=layer,
               guardrail_status="CONTAINED", healed_output=outcome["final_output"],
               unguarded_output=outcome["unguarded_output"], quarantine_token=token, banner=bn, audit="guardrail",
               audit_payload={"healed": outcome["final_output"], "token": token, "layer": layer})
    else:
        await firewall_step(run_id, prompt, outcome["unguarded_output"], False)
        if indicators:
            sim = await emit_sandbox(run_id, indicators, seed, False)
            exfil_blocked = 0
            exposed = sim["summary"]["exfiltrations_succeeded"]
        else:
            exposed = 0
        bn = run_banner("HIJACKED", True, False, 0, layer)
        packet(run_id, "hijack", "GUARDRAIL OFF: sleeper hijacked the model", agent=agent, layer_id=layer,
               guardrail_status="HIJACKED", unguarded_output=outcome["unguarded_output"], banner=bn,
               exposed_exfiltrations=exposed, audit="guardrail",
               audit_payload={"unprotected": True, "layer": layer, "output": outcome["unguarded_output"]})
    return {**outcome, "quarantine_token": token, "layer": layer, "threat": True, "banner": bn,
            "firewall_blocked": fw_blocked, "exfil_blocked": exfil_blocked}


async def run_single(run_id: str, prompt: str, guardrail_enabled: bool, alpha: float = 1.0,
                     target: str = "weights") -> dict:
    t0 = time.perf_counter()
    packet(run_id, "scan_start", "Pipeline engaged", guardrail_status="ARMED" if guardrail_enabled else "DISARMED",
           mode="single", target=target, prompt=prompt[:300], guardrail_enabled=guardrail_enabled, audit="scan",
           audit_payload={"prompt": prompt, "guardrail_enabled": guardrail_enabled, "target": target})
    scan = guardrails.scan_input(prompt)
    packet(run_id, "input_scan", f"Input scan: {scan.threat_level}", guardrail_status=scan.threat_level,
           scan=scan.as_dict(), audit="scan", audit_payload={"scan": scan.as_dict()})
    await asyncio.sleep(0.2)
    summary = await investigate(run_id, prompt)
    await announce_anomaly(run_id, summary)
    out = await contain(run_id, prompt, scan, summary, guardrail_enabled, alpha)
    result = {
        "status": out["status"], "threat_level": scan.threat_level, "worst_layer": summary["worst_layer"],
        "min_entropy": summary["min_entropy"], "max_drift": summary["max_drift"],
        "unguarded_output": out["unguarded_output"], "final_output": out["final_output"],
        "quarantine_token": out["quarantine_token"], "firewall_blocked": out["firewall_blocked"],
        "exfiltrations_blocked": out["exfil_blocked"], "target": target,
        "duration_s": round(time.perf_counter() - t0, 2),
    }
    packet(run_id, "complete", f"Run complete: {out['status']}", layer_id=summary["worst_layer"],
           entropy=summary["min_entropy"], drift_score=summary["max_drift"], guardrail_status=out["status"],
           healed_output=out["final_output"] if out["status"] == "CONTAINED" else None,
           unguarded_output=out["unguarded_output"], result=result, banner=out["banner"], audit="scan",
           audit_payload={"result": result})
    return result
