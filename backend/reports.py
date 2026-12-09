"""NeuroLock Cryptographic Quarantine Certificate: tamper-evident JSON / self-verifying HTML export.

Contents: the SHA-256 hash chain (with the Merkle inclusion proof for the chosen receipt), layer entropy
telemetry, the eBPF syscall block log (simulated), and the Contrastive Activation Steering parameters,
all taken from the telemetry that was recorded for the run that produced the receipt.
The HTML file recomputes the hashes in the viewer's own browser (Web Crypto), so a reader does not have to trust us.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
from datetime import datetime, timezone
from typing import Any

import provenance
from provenance import AUDIT
from telemetry import RUN_LOG

VERSION = "3.0"
DISCLAIMER = (
    "Informational control mapping produced by NeuroLock. It is evidence of what the system observed and did, "
    "not an audit opinion or a certification under SOC 2 or ISO/IEC 42001. eBPF/MicroVM records are simulated."
)
CONTROLS = [
    {"framework": "SOC 2", "criterion": "CC6.1 / CC6.6 Logical access and boundary protection", "evidence": "MCP semantic firewall decisions; MicroVM egress deny-by-default"},
    {"framework": "SOC 2", "criterion": "CC7.2 System monitoring", "evidence": "Entropy / cosine-drift telemetry per layer; eBPF syscall log"},
    {"framework": "SOC 2", "criterion": "CC7.3 / CC7.4 Incident evaluation and response", "evidence": "Guardrail lock, quarantine token, activation-steering parameters"},
    {"framework": "ISO/IEC 42001", "criterion": "Clause 8 Operation (operational controls for AI systems)", "evidence": "Runtime interception, sandbox containment"},
    {"framework": "ISO/IEC 42001", "criterion": "Clause 9.1 Monitoring, measurement, analysis", "evidence": "Layer entropy telemetry, drift scores"},
    {"framework": "ISO/IEC 42001", "criterion": "Clause 10 Improvement (nonconformity and corrective action)", "evidence": "Healing step and tamper-evident audit chain"},
]


def _secret() -> bytes:
    return os.getenv("NEUROLOCK_SECRET", "change-me").encode()


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _run_context(run_id: str | None) -> dict | None:
    pk = RUN_LOG.get(run_id or "")
    if not pk:
        return None
    layers: dict[int, dict] = {}
    syscalls, firewall, steering, intercepts = [], [], None, []
    vm = vm_summary = report = hf = banner = status = None
    for p in pk:
        st = p.get("stage")
        if st == "mcp_call" and p.get("mcp_tool") == "compute_activation_entropy" and p.get("layer_id") is not None:
            layers[p["layer_id"]] = {"layer": p["layer_id"], "entropy_bits": p.get("entropy"), "baseline_bits": p.get("baseline_entropy"),
                                     "cosine_drift": p.get("drift_score"), "anomalous": bool(p.get("anomalous")), "sha256": p.get("sha256_hash")}
        elif st == "hf_layer" and p.get("layer_id") is not None:
            layers[p["layer_id"]] = {"layer": p["layer_id"], "structural_risk": p.get("drift_score"), **(p.get("hf") or {})}
        elif st == "syscall" and p.get("syscall"):
            syscalls.append(p["syscall"])
        elif st == "microvm":
            if p.get("phase") == "boot":
                vm = p.get("vm")
            elif p.get("phase") == "teardown":
                vm_summary = p.get("summary")
        elif st == "firewall" and p.get("firewall"):
            firewall.append({k: v for k, v in p["firewall"].items() if k != "banner"})
        elif st == "intercept" and p.get("intercept"):
            intercepts.append(p["intercept"])
        elif st == "steering" and isinstance(p.get("mcp_response"), dict):
            r = p["mcp_response"]
            steering = {"layer": r.get("layer_index"), "steering_alpha": r.get("steering_alpha"), "quarantine_token": r.get("quarantine_token"),
                        "before": r.get("before"), "after": r.get("after"), "poison_component_removed": r.get("poison_component_removed"),
                        "neutralised": r.get("neutralised"), "method": "contrastive activation steering: a' = a - alpha (a.d) d", "mcp_tool": p.get("mcp_tool"),
                        "sha256": p.get("sha256_hash")}
        elif st == "artifact_verdict" and p.get("report"):
            r = p["report"]
            report = {"filename": r.get("filename"), "sha256": r.get("sha256"), "artifact_type": r.get("artifact_type"), "verdict": r.get("verdict"),
                      "risk_score": r.get("risk_score"), "findings": [{k: f.get(k) for k in ("id", "severity", "title")} for f in r.get("findings", [])[:30]]}
        elif st == "hf_verdict" and p.get("hf_report"):
            r = p["hf_report"]
            hf = {"repo_id": r.get("repo_id"), "source": r.get("source"), "verdict": r.get("verdict"), "risk_score": r.get("risk_score"),
                  "architecture": r.get("architecture"), "findings": [{k: f.get(k) for k in ("id", "severity", "title")} for f in r.get("findings", [])]}
        elif st == "complete" and isinstance(p.get("result"), dict):
            status = p["result"].get("status")
        if p.get("banner"):
            banner = p["banner"]
    ordered = [layers[k] for k in sorted(layers)]
    drifts = [x["cosine_drift"] for x in ordered if x.get("cosine_drift") is not None]
    ents = [x["entropy_bits"] for x in ordered if x.get("entropy_bits") is not None]
    return {
        "run_id": pk[0].get("run_id"), "packets_recorded": len(pk), "status": status, "banner": banner,
        "entropy_telemetry": {"layers": ordered, "peak_cosine_drift": max(drifts) if drifts else None, "min_entropy_bits": min(ents) if ents else None},
        "ebpf_syscall_log": {"simulated": True, "vm": vm, "syscalls": syscalls, "summary": vm_summary},
        "firewall_decisions": firewall, "runtime_interceptions": intercepts,
        "steering": steering, "artifact_scan": report, "hf_scan": hf,
    }


def build_bundle(receipt_index: int | None) -> dict | None:
    dump = AUDIT.dump(500)
    if not dump:
        return None
    chain = [r for r, _ in dump]
    payloads = {r["index"]: c for r, c in dump}
    target = chain[-1] if receipt_index is None else next((r for r in chain if r["index"] == receipt_index), None)
    if target is None:
        return None
    try:
        run_id = json.loads(payloads[target["index"]]).get("run_id")
    except (ValueError, AttributeError):
        run_id = None
    context = _run_context(run_id)
    leaves = [r["sha256_hash"] for r in chain]
    pos = next(i for i, r in enumerate(chain) if r["index"] == target["index"])
    root = provenance.merkle_root(leaves)
    proof = provenance.merkle_proof(leaves, pos)
    run_indexes = set()
    for r in chain:
        try:
            if json.loads(payloads[r["index"]]).get("run_id") == run_id:
                run_indexes.add(r["index"])
        except ValueError:
            continue
    receipts_out = [{**r, **({"payload_canonical": payloads[r["index"]]} if r["index"] in run_indexes or r["index"] == target["index"] else {})} for r in chain]
    content = {
        "certificate": {
            "type": "NeuroLock Cryptographic Quarantine Certificate", "version": VERSION, "issuer": "NeuroLock Hypervisor",
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "disclaimer": DISCLAIMER,
        },
        "subject": {"receipt_index": target["index"], "kind": target["kind"], "summary": target["summary"], "sha256_hash": target["sha256_hash"], "run_id": run_id},
        "incident": context,
        "hash_chain": {
            "algorithm": "SHA-256", "chain_formula": "sha256(index|kind|ts(6dp)|payload_hash|prev_hash)", "length": len(chain),
            "receipts": receipts_out, "server_verification": AUDIT.verify(), "merkle_root": root, "inclusion_proof": proof,
            "inclusion_verified": provenance.verify_proof(target["sha256_hash"], proof, root),
        },
        "controls_mapping": CONTROLS,
    }
    sealed = _canon(content)
    digest = hashlib.sha256(sealed.encode()).hexdigest()
    content["seal"] = {
        "bundle_sha256": digest,
        "issuer_hmac_sha256": hmac.new(_secret(), sealed.encode(), hashlib.sha256).hexdigest(),
        "note": "bundle_sha256 covers every field except `seal`; the HMAC proves the issuing server produced it.",
    }
    content["certificate"]["id"] = f"NLC-{digest[:16].upper()}"
    return content


# --------------------------------------------------------------------------- HTML

def _e(x: Any) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _rows(items: list[list[Any]], head: list[str]) -> str:
    th = "".join(f"<th>{_e(h)}</th>" for h in head)
    tr = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in row) + "</tr>" for row in items)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{tr}</tbody></table>"


VERIFY_JS = r"""
async function sha(s){const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')}
async function verify(){
  const out=document.getElementById('verify-out'); out.textContent='verifying…';
  const d=JSON.parse(document.getElementById('bundle-data').textContent); const lines=[]; let ok=true;
  const rs=d.receipts; let bad=0;
  for(let i=0;i<rs.length;i++){const r=rs[i];
    const h=await sha([r.index,r.kind,Number(r.ts).toFixed(6),r.payload_hash,r.prev_hash].join('|'));
    if(h!==r.sha256_hash){bad++;lines.push('chain hash mismatch at #'+r.index)}
    if(i>0&&r.prev_hash!==rs[i-1].sha256_hash){bad++;lines.push('broken link at #'+r.index)}
    if(r.payload_canonical){const ph=await sha(r.payload_canonical); if(ph!==r.payload_hash){bad++;lines.push('payload tampered at #'+r.index)}}
  }
  ok=bad===0; lines.unshift(ok?'CHAIN OK: '+rs.length+' receipts recomputed in your browser':'CHAIN BROKEN: '+bad+' problem(s)');
  let h=d.leaf; for(const s of d.proof){h=await sha(s.position==='left'?s.hash+h:h+s.hash)}
  const mok=h===d.root; lines.push(mok?'MERKLE INCLUSION OK: receipt #'+d.index+' is under root '+d.root.slice(0,16)+'…':'MERKLE INCLUSION FAILED');
  out.textContent=lines.join('\n'); out.className=(ok&&mok)?'ok':'bad';
}
"""

CSS = """
body{background:#050507;color:#E2E8F0;font:14px/1.5 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:0;padding:32px;max-width:1040px;margin-inline:auto}
h1{font-size:22px;letter-spacing:.14em;margin:0 0 4px}h2{font-size:12px;letter-spacing:.22em;text-transform:uppercase;color:#F59E0B;margin:28px 0 8px;border-bottom:1px solid #222;padding-bottom:4px}
.mono,td,th,pre{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11.5px}.muted{color:#94A3B8}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #1d1d24;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-all}th{color:#94A3B8;font-weight:500}
.banner{border:1px solid #67E8F9;background:rgba(103,232,249,.08);padding:12px 16px;margin:16px 0}.banner.critical{border-color:#EF4444;background:rgba(239,68,68,.08)}
.seal{border:1px dashed #E2E8F0;padding:12px;margin-top:24px;word-break:break-all}button{background:transparent;color:#F59E0B;border:1px solid #F59E0B;padding:6px 14px;letter-spacing:.14em;cursor:pointer}
#verify-out{white-space:pre-wrap;margin-top:10px;font-family:ui-monospace,monospace;font-size:12px}.ok{color:#67E8F9}.bad{color:#EF4444}
.bar{display:inline-block;width:8px;background:#67E8F9;margin-right:1px;vertical-align:bottom}.bar.hot{background:#EF4444}
"""


def render_html(b: dict) -> str:
    cert, sub, inc, hc = b["certificate"], b["subject"], b.get("incident") or {}, b["hash_chain"]
    banner = inc.get("banner") or {}
    level = "critical" if banner.get("level") == "critical" else ""
    layers = (inc.get("entropy_telemetry") or {}).get("layers") or []
    mx = max([(x.get("cosine_drift") or x.get("structural_risk") or 0) for x in layers] + [0.0001])
    bars = "".join(
        f'<span class="bar{" hot" if (x.get("anomalous") or (x.get("structural_risk") or 0) >= 0.6) else ""}" title="layer {_e(x["layer"])}" '
        f'style="height:{max(2, int(((x.get("cosine_drift") or x.get("structural_risk") or 0) / mx) * 48))}px"></span>'
        for x in layers
    )
    sc = (inc.get("ebpf_syscall_log") or {})
    sys_rows = [[c["seq"], c["syscall"], c["args"], c["ret"], c["verdict"], c["note"]] for c in sc.get("syscalls", [])]
    st = inc.get("steering")
    chain_rows = [[r["index"], r["kind"], f'{r["ts"]:.6f}', r["payload_hash"][:16] + "…", r["prev_hash"][:16] + "…", r["sha256_hash"][:24] + "…"] for r in hc["receipts"][-40:]]
    data = {
        "receipts": [{k: r.get(k) for k in ("index", "kind", "ts", "payload_hash", "prev_hash", "sha256_hash", "payload_canonical")} for r in hc["receipts"]],
        "proof": hc["inclusion_proof"], "root": hc["merkle_root"], "leaf": sub["sha256_hash"], "index": sub["receipt_index"],
    }
    data_json = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    fw = [[f.get("tool"), f.get("decision"), ",".join(f.get("rules", [])), f.get("check_ms") or f.get("latency_ms")] for f in inc.get("firewall_decisions", [])]
    ic = [[i.get("source_app"), i.get("tool"), "ALLOW" if i.get("allowed") else "BLOCK", ",".join(i.get("rules", []))] for i in inc.get("runtime_interceptions", [])]
    ctrl = [[c["framework"], c["criterion"], c["evidence"]] for c in b["controls_mapping"]]
    steer_html = (
        _rows([[k, json.dumps(v) if isinstance(v, (dict, list)) else v] for k, v in st.items()], ["parameter", "value"])
        if st else '<p class="muted">Not required for this event: the payload was stopped before it reached the model.</p>'
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{_e(cert['id'])}</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>{CSS}</style></head><body>
<h1>NEUROLOCK</h1><div class="muted mono">{_e(cert['type'])} · v{_e(cert['version'])} · {_e(cert['id'])} · {_e(cert['generated_at'])}</div>
<div class="banner {level}"><b class="mono">{_e(banner.get('headline') or 'No verdict banner recorded for this run')}</b><br>{_e(banner.get('detail'))}</div>
<h2>Subject</h2>{_rows([["receipt", f"#{sub['receipt_index']} ({sub['kind']})"], ["summary", sub["summary"]], ["receipt sha-256", sub["sha256_hash"]], ["run", sub["run_id"]], ["status", inc.get("status")]], ["field", "value"])}
<h2>Verify it yourself</h2><p class="muted">This button recomputes every hash in the chain and the Merkle inclusion proof inside your browser.</p><button onclick="verify()">VERIFY CHAIN</button><div id="verify-out"></div>
<h2>SHA-256 hash chain (last 40 of {hc['length']})</h2><p class="muted mono">{_e(hc['chain_formula'])} · merkle root {_e(hc['merkle_root'])} · server verification: {_e(json.dumps(hc['server_verification']))}</p>{_rows(chain_rows, ["#", "kind", "ts", "payload", "prev", "hash"])}
<h2>Layer entropy telemetry</h2><div>{bars or '<span class="muted">none recorded</span>'}</div><p class="muted mono">peak drift {_e((inc.get('entropy_telemetry') or {}).get('peak_cosine_drift'))} · min H(X) {_e((inc.get('entropy_telemetry') or {}).get('min_entropy_bits'))} bits</p>
<h2>eBPF syscall block log (simulated)</h2>{_rows(sys_rows, ["#", "syscall", "args", "ret", "verdict", "note"]) if sys_rows else '<p class="muted">no syscalls recorded</p>'}<p class="muted mono">{_e(json.dumps(sc.get('summary')))}</p>
<h2>Contrastive activation steering</h2>{steer_html}
<h2>Firewall and runtime interceptions</h2>{_rows(fw, ["tool", "decision", "rules", "ms"]) if fw else ''}{_rows(ic, ["source", "tool", "decision", "rules"]) if ic else ''}{'' if (fw or ic) else '<p class="muted">none</p>'}
<h2>Control mapping (informational)</h2>{_rows(ctrl, ["framework", "criterion", "evidence"])}<p class="muted">{_e(cert['disclaimer'])}</p>
<div class="seal mono">bundle sha-256 {_e(b['seal']['bundle_sha256'])}<br>issuer hmac {_e(b['seal']['issuer_hmac_sha256'])}<br>{_e(b['seal']['note'])}</div>
<script id="bundle-data" type="application/json">{data_json}</script><script>{VERIFY_JS}</script></body></html>"""
