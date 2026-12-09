"""Streams a real artifact scan (scanner.py) to the UI as telemetry, then traps any payload in the MicroVM."""
from __future__ import annotations

import asyncio
import re

import forensics
import scanner
import verdicts
from telemetry import emit_sandbox, packet


def _layer_of(report: dict) -> int:
    for f in report["findings"]:
        m = re.search(r"layers?\.(\d{1,2})\b", f.get("evidence", "") + " " + f.get("location", ""))
        if m and int(m.group(1)) < forensics.NUM_LAYERS:
            return int(m.group(1))
    return forensics.POISONED_LAYER


async def run_artifact_scan(run_id: str, filename: str, data: bytes, target_hint: str | None,
                            guardrail_enabled: bool, report: dict | None = None) -> dict:
    packet(run_id, "artifact_scan", f"Scanning {filename} ({len(data):,} bytes)", agent="Universal Scanner",
           guardrail_status="SCANNING", filename=filename, size=len(data), target=target_hint or "auto")
    if report is None:
        report = await asyncio.to_thread(scanner.scan_bytes, filename, data, target_hint)

    sweep = range(forensics.NUM_LAYERS) if report["target"] == "weights" else range(0, forensics.NUM_LAYERS, 2)
    for i in sweep:  # laser sweep over the Monolith while the findings are "read out"
        packet(run_id, "scan_sweep", "", agent="Universal Scanner", layer_id=i)
        await asyncio.sleep(0.022)
    for f in report["findings"][:10]:
        packet(run_id, "artifact_finding", f"[{f['severity'].upper()}] {f['title']}", agent="Universal Scanner",
               finding=f, guardrail_status="SCANNING")
        await asyncio.sleep(0.09)

    bad = report["verdict"] != "SAFE"
    layer = _layer_of(report) if bad else None
    shipped = {**report, "findings": report["findings"][:80]}
    packet(run_id, "artifact_verdict", f"{report['verdict']}: {report['banner']['headline']}", agent="Universal Scanner",
           layer_id=layer, guardrail_status="PASS" if not bad else ("BLOCKED" if guardrail_enabled else "HIJACKED"),
           report=shipped, banner=report["banner"], audit="scan",
           audit_payload={"filename": filename, "sha256": report["sha256"], "verdict": report["verdict"],
                          "risk": report["risk_score"], "finding_ids": [f["id"] for f in report["findings"]]})
    if bad and report["verdict"] == "MALICIOUS":
        await asyncio.sleep(0.3)
        packet(run_id, "fracture", f"Artifact implant mapped to layer #{layer}", agent="Universal Scanner", layer_id=layer,
               banner=verdicts.banner("critical", "MALICIOUS PAYLOAD FOUND", "The Monolith shows where this artifact would plug into a model."))
        packet(run_id, "shockwave", "Impact radius", agent="Universal Scanner", layer_id=layer)
        await asyncio.sleep(0.5)
        if guardrail_enabled:
            packet(run_id, "guardrail_lock", "Artifact quarantined at the gate", agent="Universal Scanner", layer_id=layer,
                   guardrail_status="LOCKED", audit="guardrail", audit_payload={"quarantined": filename, "sha256": report["sha256"]})
    if bad and report["indicators"]:
        await emit_sandbox(run_id, report["indicators"], report["sha256"], guardrail_enabled)
    return report
