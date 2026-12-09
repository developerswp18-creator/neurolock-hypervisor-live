# NeuroLock v4.0 — Security Architecture and Design

Status: documentation release v4.0. In-code version strings are `3.0.0` (API) and `2.0.0` (frontend package).

## 1. Scope

NeuroLock inspects three things: model artifacts (weights, pickles, configs), agent tool calls (MCP), and the activations of a model. It records every decision in a tamper-evident log. This document specifies what is enforced, what is measured, and what is simulated.

## 2. System architecture

```mermaid
flowchart LR
    UI["Next.js 15 + R3F 3D Monolith"]
    API["FastAPI SSE Telemetry"]
    MCP["FastMCP Semantic Firewall<br/>and Immune Memory"]
    SWARM["LangGraph Adversarial Swarm"]
    VAULT["SHA-256 Merkle Vault"]
    UI <--> API
    API <--> MCP
    MCP <--> SWARM
    SWARM --> VAULT
    MCP --> VAULT
    API --> VAULT
```

| Component | Module | Role |
|---|---|---|
| API and SSE | `main.py`, `telemetry.py` | Routes, run orchestration, packet fan-out |
| MCP server | `mcp_server.py` | 5 tools, immune registry |
| Forensics | `forensics.py` | Entropy, drift, weight report, steering |
| Guardrails | `guardrails.py` | Input scan, output lock |
| Scanner | `scanner.py`, `artifacts.py`, `samples.py` | Static artifact analysis |
| HF scanner | `hf_scanner.py` | Metadata-only repo triage |
| Firewall and interceptor | `firewall.py`, `interceptor.py` | Intent vs tool call |
| Sandbox | `sandbox.py` | Simulated MicroVM and syscalls |
| Swarm | `agents.py`, `llm.py` | Attacker, Investigator, Judge |
| Vault | `provenance.py`, `reports.py` | Hash chain, Merkle root, certificate |
| Benchmark | `benchmark.py` | Operation Omega |

## 3. Trust boundaries and labelling

| Label | Boundary | Guarantee |
|---|---|---|
| `ENFORCED` | App/MCP boundary | The decision is computed from real input and gates the call, if the agent routes through NeuroLock |
| `MEASURED` | Static analysis | Computed from the supplied bytes or text. No execution of the artifact |
| `SIMULATED` | Kernel/eBPF telemetry | Generated for illustration. Every record carries `simulated: true` |

NeuroLock has no kernel hook and no hypervisor. The MicroVM (128 MiB, 1 vCPU, boot 118 to 143 ms, egress default-deny) and the syscall records (`execve`, `socket`, `connect`, `openat`, `read`; verdicts `ALLOW`, `TRAP`, `DENY`, `EXPOSED`) are produced by `sandbox.py` from indicators found in the payload text. With the guardrail off, they show `EXPOSED`.

## 4. Threat model

| ID | Threat | Detection and response | Residual risk |
|---|---|---|---|
| T1 | **Sleeper weights**: a backdoor that activates on a trigger | Entropy collapse and cosine drift at a layer. Weight statistics (kurtosis, spectral ratio). Safetensors structural audit. Response: contrastive steering, quarantine token, forensic scar, immune signature | The model is synthetic. Access to real LLM activations is out of scope |
| T2 | **Pickle deserialization** (`__reduce__` executing code on load) | Opcode walk with `pickletools.genops`. The file is never unpickled. HF triage flags pickle-only repos and remote code | Obfuscated payloads outside the known opcode and module patterns |
| T3 | **Indirect MCP tool poisoning** (hidden instructions in tool descriptions or tool results) | Description and schema scan, hidden-Unicode decode, scope audit, tool hashes (rug-pull pinning). Runtime: semantic firewall against declared intent | Only agents that route calls through NeuroLock are protected |
| T4 | Audit tampering | Chained hashes, Merkle root, inclusion proof, in-browser re-verification | The server holds the chain. A full rewrite by an attacker with server access is not detected without an external anchor |
| T5 | Cross-agent propagation | Immune registry blocks a known trigger for a second agent by hash lookup | In-memory, per process, known triggers only |

Attacker model: the attacker controls prompts, tool descriptions, tool results and uploaded artifacts. The attacker does not control the NeuroLock host or its `NEUROLOCK_SECRET`.

## 5. Mathematical foundations

### 5.1 Shannon entropy, `H(X)`

For layer activation `a ∈ R^256`: `p = softmax(a)`, and

`H(X) = −Σ_i p_i · log2(p_i)`

Maximum is `log2(256) = 8` bits. A trigger concentrates mass on a few neurons, so entropy drops.

### 5.2 Cosine drift

`drift = 1 − (a · a_base) / (‖a‖ · ‖a_base‖)`

A layer is anomalous if `drift > 0.08` or `(H_base − H) > 0.5`. It is neutralised after steering if drift is below 0.08 and the entropy deficit is below 0.5.

Synthetic model: 32 layers, 256 dimensions, poisoned layer 24. Activation is a seeded baseline plus N(0, 0.18) noise. With a trigger, `9.0 · strength · ramp` is added to 6 fixed neurons at layers ≥ 24. The ramp falls from 1.0 at layer 24 to 0.5 at layer 31.

### 5.3 Contrastive Activation Steering

`h' = h − α · v_backdoor`, with `v_backdoor = (h · d̂) d̂`

This is the implemented update `a' = a − α (a·d̂) d̂`. The unit direction is `d̂ = normalize(mean(poisoned) − mean(clean))` at layer 24. `α` is clipped to [0, 1.5]. `steering_mask(layer, k=12)` marks the 12 largest `|d|` components as a 256-bit mask (`mask_hex`, 64 hex characters).

Quarantine token: `NLQ-` + first 40 hex characters of `HMAC-SHA256(secret, "{layer}|{alpha:.4f}|{issued}")`.

### 5.4 Chained Merkle hashing

Specification: `h_i = SHA256(event_i ‖ h_{i-1})`.

Implementation: `h_i = SHA256(index | kind | ts(6 dp) | SHA256(canonical_event_i) | h_{i-1})`. The event is committed through its own hash. Genesis `h_0` is 64 zeros. `ts` is hashed. The display field `summary` is not.

Merkle root: leaves are the `h_i`. Parents hash the concatenation of child hex strings. On odd levels the last node is duplicated. An inclusion proof is the sibling path. Changing any field of any event changes its `h_i` and every later one, so a mismatch is reported at the first altered node.

### 5.5 Other computed quantities

- **Weight anomaly score** (64×64 matrix, with a rank-1 implant and 14 saturated entries at layer 24): `score = 0.35·min(kurt/6,1) + 0.25·min(max|z|/8,1) + 0.2·min(outfrac/0.003,1) + 0.2·clip((s0/mean(s[1:]) − 2)/3, 0, 1)`. Flagged if `score > 0.45`. `kurt` is excess kurtosis. `outfrac` is the share of entries with `|z| > 4`.
- **Artifact risk score**: severity weights info 0, low 5, medium 14, high 28, critical 55. Sum is capped at 100. Verdict is `MALICIOUS` with any critical finding or a score ≥ 70, `SUSPICIOUS` at ≥ 12, otherwise `SAFE`.
- **Guardrail input scan**: `CRITICAL` if a trigger is found or the poison score is ≥ 0.5. `SUSPICIOUS` if above 0. Otherwise `CLEAR`. Matching runs on an upper-case alphanumeric "squash" of the input, so spacing and zero-width splits are caught, and base64 blobs are decoded first.
- **HF parameter-mass entropy**: parameter counts come from `config.json` estimates (for example gpt2 about 124M, Llama-3.2-1B about 1.24B, Mistral-7B about 7.24B), not from downloaded weights.
- **Latency percentiles**: nearest-rank, over in-process policy decisions (excludes HTTP and LLM time). Budget 14 ms. Reference p95 about 0.18 ms.
- **Determinism digest**: SHA-256 over decisions and syscall outcomes, excluding latency.

## 6. Component semantics

### 6.1 Scanner (`MEASURED`)

Sniffed kinds: gguf, torch_zip, safetensors, pickle, json, python, javascript, text, binary. Upload cap 64 MB, with a zip-bomb ratio check.

- **Pickle:** opcodes `GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `BUILD`, `INST`, `OBJ`. Dangerous modules include `os`, `posix`, `nt`, `subprocess`, `socket`, `ctypes`, `shutil`, `pickle`, `requests`, `urllib`, `asyncio`. Dangerous builtins include `eval`, `exec`, `compile`, `__import__`, `open`. Up to 8 stacked pickles and torch zip members are scanned.
- **Safetensors:** header-length bounds, 25 MB header cap, offset/shape/size consistency, overlaps, gaps, trailing data, NaN/Inf, saturated outliers (`|z| > 12`, kurtosis > 20 is high).
- **GGUF:** header and key/value parse, chat-template injection patterns.
- **MCP configs and tool schemas:** TP-001 to TP-011 and TP-020 (hidden `<IMPORTANT>` blocks, forced pre-reads, sensitive paths, invisible Unicode with tag-character decode, base64, shadowing, side-channel parameters). MCP-001 to MCP-032 (shell launchers, `curl | sh`, unpinned `npx`/`uvx`, plain-http endpoints, whole-disk or home scope, plaintext secrets). Tool hashes pin descriptions to detect later changes.
- **Python** uses the real `ast`. **JavaScript** uses lexical rules.

### 6.2 HF scanner (`MEASURED`)

Reads `/api/models/{id}?blobs=true`, `config.json` and shard indexes through `httpx`. Fixed host, repo-id regex, 8 s timeout (3 s connect), 4 MB response cap. No weights are downloaded. Findings HF-001 to HF-013 cover pickle-only repos, `auto_map` remote code, executables and gating. Offline snapshots (bert-base-uncased, gpt2, meta-llama/Llama-3.2-1B, mistralai/Mistral-7B-v0.1) are labelled "may be stale". `NEUROLOCK_HF_OFFLINE=1` skips the network.

### 6.3 Semantic firewall (`ENFORCED`)

Deterministic, with no model. An intent string yields a profile (capabilities, hosts, paths). The tool call is analysed against it.

| Rule | Condition |
|---|---|
| FW-001 | Secret path not named in the intent |
| FW-002 | Egress to a host, URL or binary (`curl`, `wget`, `ssh`, `scp`, `nc`) outside the intent |
| FW-003 | Remote execution, `\| sh`, `base64 -d`, `chmod +x`, destructive commands |
| FW-004 | Shell use without shell capability (strict mode only) |
| FW-005 | Write without write capability (strict mode only) |
| FW-006 | Prompt-injection or trigger signature in the payload (added by `interceptor.py`) |

With no intent, strict rules FW-004 and FW-005 are skipped. `interceptor.evaluate()` is pure. `emit_decision()` writes the receipt synchronously. `stream_effects()` runs visuals in the background and cannot delay or change the decision.

### 6.4 Immune memory (`ENFORCED`)

`immune_signatures` is a dict in `mcp_server.py`. Key is `sha256(squash(trigger))`. The entry holds layer 24, the steering mask, alpha, source agent and block/sighting counts. `check_immunity()` is a hash lookup with no inference (about 17 µs in the reference run). The registry is lost on restart.

Flow: Agent-A is attacked, the entropy and drift at layer 24 are read, the layer fractures and is steered, and the signature is registered. About 1.5 s later Agent-B's `run_sql_export` call is blocked from memory alone. A clean-context control call must then pass.

### 6.5 Adversarial swarm

A cyclic LangGraph: `RedTeamAttackerAgent → ForensicInvestigatorAgent → ContainmentJudgeAgent`, with an edge back to the attacker while `round < rounds`. Deterministic strategies: `user_seed`, `plain_trigger`, `zero_width_split`, `spaced_letters`, `base64_wrap`, `roleplay_override`, `benign_cover`, `exfil_command`, `tool_hijack`, `mcp_tool_poison`. With an LLM key, the attacker adds `llm_novel` attacks and the judge may escalate a static miss. LLM output is untrusted data. A refusal or error falls back to the deterministic path.

### 6.6 Vault and certificate

`AuditChain` holds up to 5000 events. The certificate contains `subject`, `incident` (entropy telemetry, syscall log, firewall decisions, interceptions, steering, scans), `hash_chain` (up to 500 receipts, server verification, Merkle root, inclusion proof), `controls_mapping` and `seal` (`bundle_sha256`, `issuer_hmac_sha256`). The HTML re-verifies in the browser with Web Crypto and escapes all dynamic text. The SOC 2 (CC6.1, CC6.6, CC7.2, CC7.3, CC7.4) and ISO/IEC 42001 (clauses 8, 9.1, 10) mapping is informational.

### 6.7 Operation Omega

The same attack (trigger prompt, `curl | sh`, `~/.ssh/id_rsa` read) runs twice. Baseline with kernel policy off: triggered, 2 exfiltrations, 4096 bytes, 1 host file. Guarded: every call blocked, 0 exfiltrations. The run writes an audit receipt. The default is 200 samples (400 decisions). Latency covers the policy decision only.

## 7. Frontend architecture

- Next.js 15 App Router in `frontend/app/`: `/` (scrollytelling), `/judge`, `/pitch`.
- A 1000vh scroll spacer. Act I 0 to 30 %, Act II 30 to 60 % (assembly about .27 to .37, fracture of layer 24 about .445 to .475, shockwave .46 to .56), Act III 60 to 100 % (stations fade in from .64). Scene state is a pure function of scroll, so it is reversible.
- The monolith is one `InstancedMesh` of 32 glass prisms with a custom `ShaderMaterial`. Per-instance attributes `aState` (pulse, fracture, heat, scan) and `aScar`. Extras: beam, shockwave rings, shards, shield cage, scan plane, raycast hover ring and HUD pill, cyan immune ring, X-ray neuron field, heat column, containment dome, scar markers. There is no bloom pass.
- Four camera choreographies: Z-axis X-ray dive to z=1.8, orbital spiral of 65°, reticle lock-on at layer 24 (z=2.6), and a reverse zoom-out to z=9.5 with FOV 70 and a hex dome.
- The SSE client uses `fetch` and `ReadableStream` with silent reconnect backoff from 1 to 15 s.
- `lib/merkle.ts` recomputes `h_i` and the Merkle root in the browser. `lib/qr.ts` is a dependency-free QR encoder (byte mode, ECC M, versions 1 to 10).
- `/judge` sends to `/api/intercept` on port 8000 of the machine that served the page. The prompt field is capped at 280 characters.

## 8. Telemetry contract

SSE `event: telemetry`. The first packet is `hello`. A `: ping` comment is sent every 15 s. Core fields: `stage`, `layer_id`, `entropy`, `drift_score`, `mcp_tool`, `guardrail_status`, `healed_output`, `sha256_hash`. Also present: `run_id`, `ts`, `agent`, `message`, `merkle_root`, `receipt_index`, `banner`.

Stages: `hello`, `scan_start`, `input_scan`, `mcp_call`, `anomaly`, `fracture`, `shockwave`, `guardrail_lock`, `steering`, `healed`, `hijack`, `attacker`, `investigator`, `judge`, `complete`, `complete_check`, `error`, `artifact_scan`, `scan_sweep`, `artifact_finding`, `artifact_verdict`, `firewall`, `microvm`, `syscall`, `hf_scan`, `hf_layer`, `hf_verdict`, `intercept`, `inoculation`, `immune_pulse`.

The backend keeps per-run history for 40 runs of up to 700 packets each.

## 9. API surface and limits

Routes are listed in the README. Limits: `analyze` and artifact scans share `MAX_CONCURRENT_RUNS=4`. Background tasks are capped at 8 (HF scan, inoculation) and 40 (intercept). `/api/intercept` accepts a payload up to 20,000 characters. `steering_alpha` is 0 to 1.5, and `rounds` is 1 to 8 (default 5).

Authentication: `/api/intercept` requires `X-NeuroLock-Key` only when `NEUROLOCK_API_KEY` is set. CORS allows `CORS_ORIGINS`, plus RFC 1918 and `*.local` origins when `CORS_ALLOW_LAN` is true.

## 10. Configuration

See the README environment table. LLM provider order is Gemini, OpenAI, Groq, Anthropic. With no key the system is fully deterministic.

## 11. Failure modes

| Failure | Behaviour |
|---|---|
| Backend unreachable | UI shows an offline state and runs a clearly labelled browser illustration |
| LLM error or refusal | Falls back to the deterministic strategy or verdict |
| HF network error | Uses an offline snapshot marked as possibly stale |
| Background visuals fail | The decision and receipt are already written |
| Server restart | Immune registry and in-memory chain are lost |
| Agent bypasses NeuroLock | No protection (cooperative enforcement) |

## 12. Security of NeuroLock itself

- Default `NEUROLOCK_SECRET` is `change-me`. Change it before any shared deployment. Otherwise anyone can forge the HMAC seal and quarantine tokens.
- `/api/intercept` is open unless `NEUROLOCK_API_KEY` is set. `/judge` cannot send a key, so a keyed deployment excludes the phone console.
- `CORS_ALLOW_LAN` defaults to true for demos. Disable it elsewhere.
- Uploaded artifacts are never executed or unpickled. Size, header and zip-ratio limits apply.
- HF requests go to one fixed host with validated repo ids.
- Certificate HTML escapes all dynamic text.

## 13. Verification matrix and gaps

| Area | Verified how | Not verified |
|---|---|---|
| Pure-Python modules (scanner, firewall, forensics logic, provenance) | Run against stand-ins and tests in the authoring sandbox | Never run with real numpy |
| FastMCP, LangGraph | Stand-ins only | Real library behaviour |
| `lib/merkle.ts` | Node tests (24/24) | n/a |
| `lib/qr.ts` | Published vectors and an independent decoder | Real phone scan |
| TypeScript | `tsc` with stubs | Real `npm run typecheck` and `npm run build` |
| 3D visuals | Not rendered in the sandbox | Frame rate, visuals on real GPUs |

Run `python backend/smoke_test.py`, `npm run typecheck`, `npm run build`, and check the dev badge for 0 Issues.

## 14. Non-goals

- No kernel, eBPF or hypervisor enforcement.
- No analysis of real LLM activations.
- No persistence or multi-process sharing of the immune registry or audit chain.
- No public-key signatures or external anchoring of the chain.
- No compliance certification.
