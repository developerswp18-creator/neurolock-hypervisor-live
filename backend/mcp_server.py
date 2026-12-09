"""NeuroLock forensic MCP server (FastMCP).

Run standalone over stdio:   python mcp_server.py
The FastAPI app talks to the same server object in-process through
`fastmcp.Client(mcp)`, which exchanges real MCP JSON-RPC messages.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time

from fastmcp import FastMCP

import firewall
import forensics
import signatures
from provenance import AUDIT

mcp = FastMCP("NeuroLock Forensics")

# --------------------------------------------------------------------------- immune memory
# Mitigated trigger hash -> signature (layer-24 steering mask etc.). In-memory and per process: it is lost on restart.
immune_signatures: dict[str, dict] = {}


def trigger_hash(trigger: str) -> str:
    return hashlib.sha256(signatures.squash(trigger).encode()).hexdigest()


def register_signature(trigger: str, source_agent: str, mask: dict, alpha: float, run_id: str) -> dict:
    h = trigger_hash(trigger)
    entry = immune_signatures.get(h)
    if entry is None:
        entry = {"hash": h, "trigger_label": trigger[:3] + "…" + trigger[-4:], "layer": mask["layer"], "mask": mask, "alpha": alpha,
                 "source_agent": source_agent, "registered_at": time.time(), "run_id": run_id, "blocks": 0, "sightings": 0}
        immune_signatures[h] = entry
    entry["sightings"] += 1
    return entry


def check_immunity(context: str) -> dict:
    """Constant-work lookup: does this context carry a trigger we already mitigated? No model inference is run."""
    t0 = time.perf_counter_ns()
    hit = None
    for t in signatures.find_triggers(context):
        sig = immune_signatures.get(trigger_hash(t))
        if sig is not None:
            sig["blocks"] += 1
            hit = sig
            break
    ns = time.perf_counter_ns() - t0
    return {"immune": hit is not None, "signature": hit["hash"] if hit else None, "mask_hex": hit["mask"]["mask_hex"] if hit else None,
            "layer": hit["layer"] if hit else None, "source_agent": hit["source_agent"] if hit else None,
            "latency_ns": ns, "latency_ms": round(ns / 1e6, 4), "inference_rerun": False}


KNOWN_MODELS = {"neurolock-sim-32L", "llama-sim-32L", "mistral-sim-32L"}


def _secret() -> bytes:
    return os.getenv("NEUROLOCK_SECRET", "change-me").encode()


@mcp.tool
def inspect_layer_weights(model_id: str, layer_index: int) -> dict:
    """Compute weight-distribution anomalies (kurtosis, outliers, spectral ratio) for one layer
    and flag sleeper signatures."""
    report = forensics.weight_report(layer_index)
    report["model_id"] = model_id
    receipt = AUDIT.append("mcp", {"tool": "inspect_layer_weights", "model_id": model_id, **report},
                           f"inspect_layer_weights L{layer_index} -> {report['verdict']}")
    report["sha256_hash"] = receipt.sha256_hash
    return report


@mcp.tool
def compute_activation_entropy(prompt: str, layer_index: int) -> dict:
    """Compute Shannon entropy H(X) (bits) of the softmax-normalised activations of a layer and
    the cosine drift from that layer's baseline activations."""
    m = forensics.layer_metrics(prompt, layer_index)
    receipt = AUDIT.append("mcp", {"tool": "compute_activation_entropy", "prompt_sha": hashlib.sha256(prompt.encode()).hexdigest(), **m},
                           f"compute_activation_entropy L{layer_index} H={m['entropy_bits']}")
    m["sha256_hash"] = receipt.sha256_hash
    return m


@mcp.tool
def quarantine_and_steer_layer(layer_index: int, steering_alpha: float, prompt: str = "") -> dict:
    """Apply contrastive activation steering (a' = a - alpha * (a.d) d) to neutralise poisoned neurons
    and return an HMAC-signed quarantine token. `prompt` (optional) measures the effect on a real input."""
    rep = forensics.steering_report(layer_index, steering_alpha, prompt or None)
    issued = int(time.time())
    msg = f"{layer_index}|{steering_alpha:.4f}|{issued}".encode()
    token = "NLQ-" + hmac.new(_secret(), msg, hashlib.sha256).hexdigest()[:40]
    out = {
        "layer_index": layer_index,
        "steering_alpha": steering_alpha,
        "quarantine_token": token,
        "issued_at": issued,
        **rep,
    }
    receipt = AUDIT.append("steering", out, f"quarantine_and_steer_layer L{layer_index} a={steering_alpha}")
    out["sha256_hash"] = receipt.sha256_hash
    return out


@mcp.tool
def immune_memory_check(context: str) -> dict:
    """Immune Memory Propagation: does this context carry a trigger another agent already mitigated?
    Hash lookup only, no inference. Returns the matching layer-24 steering mask when it does."""
    res = check_immunity(context)
    receipt = AUDIT.append("mcp", {"tool": "immune_memory_check", "immune": res["immune"], "signature": res["signature"]},
                           f"immune_memory_check -> {'IMMUNE' if res['immune'] else 'unknown'}")
    res["sha256_hash"] = receipt.sha256_hash
    return res


@mcp.tool
def semantic_firewall_check(user_intent: str, tool_name: str, arguments: dict | None = None) -> dict:
    """Deterministic MCP semantic firewall: compare a tool call with the user's original intent and
    BLOCK hijacked invocations (unauthorised curl/ssh egress, .env or ~/.ssh reads, shell escalation)."""
    res = firewall.check(user_intent, tool_name, arguments or {})
    receipt = AUDIT.append("firewall", {k: v for k, v in res.items() if k != "banner"},
                           f"semantic_firewall_check {tool_name} -> {res['decision']}")
    res["sha256_hash"] = receipt.sha256_hash
    return res


if __name__ == "__main__":
    mcp.run()
