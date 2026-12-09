# NeuroLock: Requirements

NeuroLock is an autonomous neural immune system and zero-trust AI hypervisor. It detects sleeper-agent weights and prompt injections inside a (simulated) 32-layer network, contains them with hard guardrails, and heals the model with contrastive activation steering. A cinematic single-page experience tells the story and then hands the user a live forensic workspace.

## Glossary
- **Monolith**: the 3D visualisation of the 32 network layers (prisms, index 0..31).
- **Station**: a floating HUD panel in the Forensic Chamber (`mcp-station`, `entropy-station`, `redteam-station`, `guardrail-station`).
- **Sleeper trigger**: a token (default `TRIGGER_OMEGA_2026`) that activates a poisoned behaviour at layer 24.
- **Telemetry packet**: one JSON event on `GET /api/stream`.

## Requirements

### R1 Scrollytelling (Act 1, 0-30% scroll)
1. The four images in `frontend/public/images/` appear in order with the specified overlay copy in Swiss editorial typography.
2. Each image has continuous Ken Burns motion; an animated SVG film grain and vignette cover the viewport.
3. Transitions are scrubbed by GSAP ScrollTrigger and are fully reversible.
4. Past image 4 the image scales 3x, brightens and dissolves into the live R3F canvas; the 3D beam morphs into the Monolith.

### R2 Kinetic Glass Monolith (Act 2, 30-60%)
1. 32 translucent glass prisms render with subtle platinum/cyan light pulses.
2. Scrolling types the sleeper token `TRIGGER_OMEGA_2026`, fractures layer 24 into crimson and propagates an entropy shockwave. The state is a pure function of scroll position.

### R3 Forensic Chamber (Act 3, 60-100%)
1. The Monolith stays live at the centre with four frosted-obsidian stations around it.
2. MCP station: live JSON-RPC tool calls, laser scan beam on the Monolith, per-tool latency.
3. Entropy station: Shannon entropy waveform, cosine drift score, layer heatmap (2D and on the 3D Monolith).
4. Red-team station: free-form injection terminal, a swarm launcher, and a live attacker vs defender feed.
5. Guardrail station: policy shield, `Guardrail & Activation Steering: ON / OFF` toggle, unguarded vs healed output comparison, SHA-256 Merkle audit receipts.
6. Clicking a station expands it to fullscreen via Framer Motion `layoutId` while the camera lerps to a matching Monolith zone. `ESC` or `[ ← OVERVIEW ]` returns.

### R4 Audio
1. A zero-dependency Web Audio synthesiser provides a sub-bass hum, Geiger ticks on entropy spikes and a hydraulic magnetic-lock chime on guardrail seal.
2. A `[ AUDIO: ON / OFF ]` toggle sits in the top HUD (off by default, browsers require a gesture).

### R5 Backend
1. FastMCP server with `inspect_layer_weights`, `compute_activation_entropy`, `quarantine_and_steer_layer` (real NumPy maths).
2. LangGraph cyclic swarm: `RedTeamAttackerAgent`, `ForensicInvestigatorAgent`, `ContainmentJudgeAgent`.
3. Guardrails: input scanner, output behavioural lock, `guardrail_enabled` switch.
4. Provenance: chained SHA-256 Merkle audit receipts for every scan, MCP execution and guardrail lock.
5. FastAPI: CORS for `http://localhost:3000`; `POST /api/analyze`; `GET /api/stream` (SSE) with fields `stage, layer_id, entropy, drift_score, mcp_tool, guardrail_status, healed_output, sha256_hash`.
6. Works with no API key (deterministic simulation); uses OpenAI, Anthropic or Gemini when a key is set.

### R6 Quality
1. TypeScript strict, no type errors; `next build` passes.
2. ScrollTrigger and GSAP contexts are cleaned up on unmount.
3. Backend starts with `uvicorn main:app` after `pip install -r requirements.txt`.
4. Secrets only in `.env`, never committed.

---

# v2.0 additions

## R7 Universal artifact scanner
1. `POST /api/scan-artifact` accepts `.safetensors .gguf .bin .pkl .pt .json .py .ts` uploads (max 64 MB) and pasted payloads; content is sniffed, never executed.
2. Pickle streams are walked with opcode analysis (`GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `BUILD`, dangerous callables such as `os.system`, `subprocess`, `eval`, `exec`).
3. Safetensors: JSON header validation, offset/shape consistency, hidden bytes, tensor distribution anomalies.
4. MCP configs/tool schemas: tool poisoning, hidden instruction blocks, invisible Unicode, filesystem/network scope, plaintext secrets, unpinned runners.
5. Python agents: real AST; JS/TS: lexical rules.

## R8 MCP semantic firewall
1. Deterministic comparison of each tool call with the user's original intent; hijacked calls (`curl`, `ssh`, `.env`/SSH-key reads, shell escalation) are blocked in well under 1 ms.
2. Exposed as MCP tool `semantic_firewall_check` and `POST /api/firewall/check`.

## R9 eBPF + MicroVM simulator
1. Structured syscall records (`execve`, `connect`, `openat`, ...) and Firecracker-style isolation metrics derived from payload indicators; always flagged `simulated`.
2. With the guardrail OFF the same syscalls are reported as `EXPOSED` to show what NeuroLock prevents.

## R10 Living cards and four choreographies
1. Each overview card runs a continuous micro-animation (laser sweep + packets + file drop; oscilloscope + harmonic bars; radar + token ticker; hex containment ring + exfiltration counter).
2. Each card opens with a distinct camera path and Framer transition: Z-axis X-ray dive, orbital spiral 65°, reticle lock-on at layer #24, reverse zoom-out with containment dome.

## R11 Judge walkthrough and plain-English verdicts
1. `[ ▶ AUTO JUDGE DEMO ]` runs a ~36 s captioned showcase (healthy, sleeper, heal+dome) and falls back to a local simulation when the API is down.
2. Every technical metric is paired with a plain-English verdict banner.

## R12 Connection hygiene
1. API base defaults to `process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"`.
2. SSE reconnects with exponential backoff without throwing; the HUD shows `• API · LIVE (HYPERVISOR ARMED)` when connected.

---

# v3.0 additions

## R13 Live Hugging Face inspector
1. `POST /api/scan-hf {repo_id}` reads the Hub API file list, `config.json` and shard indexes over HTTPS without downloading weights; repo ids are validated (no path tricks, fixed host).
2. Flags pickle-only weights, `trust_remote_code` hooks (including cross-repo `auto_map`), executables; reports `num_hidden_layers`, `hidden_size`, etc.
3. Streams 32 `hf_layer` packets (structural risk per prism) that animate the Monolith; falls back to cached snapshots when the Hub is unavailable, never to invented data.
4. Station 01 has a repo URL / ID input and `[ scan live repo ]`.

## R14 Runtime interceptor
1. `POST /api/intercept {source_app, tool_name, payload}` returns `{allowed, verdict, merkle_hash}` after semantic-firewall + signature + kernel-policy evaluation; broadcasts the decision on `/api/stream`.
2. `backend/live_agent_sim.py` (stdlib only) drives benign and hijack scenarios; a copyable 3-line Python snippet is shown in Stations 01 and 04.
3. Optional `NEUROLOCK_API_KEY` header protection.

## R15 LLM-powered swarm
1. With a Gemini/OpenAI/Groq/Anthropic key the attacker generates novel injections and the judge returns real-LLM verdicts that may escalate static-scan misses; deterministic fallback otherwise. LLM output is treated as untrusted data.

## R16 Cryptographic Quarantine Certificate
1. `GET /api/report/bundle` returns sealed JSON or self-verifying HTML containing the hash chain + Merkle proof, entropy telemetry, eBPF log and steering parameters; all dynamic text is escaped.
2. Every receipt in Station 04 has an export button.

## R17 Zero-issue polish
1. No `transpilePackages: ["three"]` (avoids duplicate Three.js instances); `suppressHydrationWarning` on `<html>`/`<body>` for browser-extension attribute injection.

---

# v3.1 additions (developer UX)

## R18 Glass and typography
1. Frosted panels have a specular top edge (`border-top` white/15 plus a hairline highlight), layered blur and an inner sheen; all monospace metrics use tabular, slashed-zero numerals.

## R19 Prism hover
1. Raycasting over the 32 prisms highlights the hovered ring and shows `LAYER #XX · H(X) · STATUS` in a pill that follows the cursor. Hover is disabled while a station is fullscreen.

## R20 Keyboard layer
1. `Ctrl/Cmd+K` command palette (fuzzy filter, arrows, Enter, Esc); `1-4` zoom to stations; `Space` start/pause/resume the Auto Judge Demo; hotkeys are inert while typing.

## R21 Forensic diff
1. Stations 03 and 04 expanded views have a side-by-side diff: unguarded execution (left) vs NeuroLock healed output with blocked-syscall proof and steering parameters (right), aligned per section and scrolling together.

## R22 Terminal-to-browser demo
1. `backend/demo_cli.py` (stdlib only) sends real requests to `/api/intercept`; each blocked step streams laser scan, layer #24 fracture, eBPF block and healing to the browser; the CLI prints each Merkle receipt and verifies the chain.

---

# v3.2 additions (forensic proof and instrument rigor)

## R23 Historical forensic scar
1. A layer healed by steering retains a subtle amber/cyan fracture line and an immune marker; scars persist across `reset scene` until cleared explicitly.

## R24 Interactive integrity verifier
1. `[ verify integrity ]` recomputes `h_i = SHA256(event_i || h_(i-1))` and the Merkle root in the browser and compares the root with the server's.
2. `[ test tamper detection ]` mutates one field in a client-side copy and reports `TAMPER DETECTED — HASH MISMATCH AT NODE #nn`; the real chain is never changed.

## R25 Honest telemetry boundaries and Operation Omega
1. Streams are labelled `ENFORCED (APP/MCP BOUNDARY)`, `SIMULATED (KERNEL/eBPF TELEMETRY)` or `MEASURED (STATIC ANALYSIS)` with hover definitions.
2. Operation Omega compares an unprotected baseline with the guarded pipeline on the same attack; decisions are deterministic and the p95 policy latency is measured, never hard-coded.

## R26 Visual restraint
1. Crimson is reserved for active fractures, compromise and tamper alerts; geometry is square, numerals tabular, tooltips are hairline-bordered instrument tooltips rendered through a portal.

---

# v3.3 additions (cross-agent immune memory)

## R27 Immune signatures
1. `immune_signatures` (in memory, per process) maps the hash of a mitigated trigger to its layer-24 steering mask, source agent and counters.
2. `POST /api/demo/cross-agent-inoculation`: Agent-A ingests the trigger (layer-24 spike, steering, scar, signature registered); 1.5 s later Agent-B's `run_sql_export` using that context is blocked by lookup alone, with the measured lookup time reported and a cyan pulse from the layer-24 scar. A clean-context control must pass.

## R28 Handoff indicator
1. Station 01 shows `AGENT-A [QUARANTINED] ──▶ SCAR MASK ──▶ AGENT-B [INOCULATED · 0.0ms BLOCK]` (value rounded from the measured lookup, exact microseconds on hover) and a `[ TEST CROSS-AGENT IMMUNITY ]` button; the Auto Judge Demo ends with this beat.

---

# v3.4 additions (judge console and stage hardening)

## R29 Judge red-team console
1. `/judge` is a mobile-first page with a judge name and seat, three one-tap attack presets, and a custom prompt (`maxLength` 280, control characters stripped).
2. `[ INJECT PAYLOAD ]` calls `POST /api/intercept`, which drives the big screen over SSE, and shows a hash-chained SHA-256 containment receipt with a client-side chain verifier and a download of the HMAC-sealed certificate.
3. The page targets the API on the same machine that served it (never the phone's own localhost) and shows live connection status.

## R30 QR trigger and stage reset
1. `[ 📱 JUDGE QR ]` (top bar, Station 01, palette) shows a QR code for `<origin>/judge` with an editable, remembered LAN address and a clear warning for loopback addresses.
2. `R` (outside inputs, without modifiers) resets scars, alerts, results and demo state; the audit chain and backend immune registry are kept.

## R31 Offline Wi-Fi safety cache
1. `/api/scan-hf` has rich cached fixtures for `bert-base-uncased`, `gpt2`, `meta-llama/Llama-3.2-1B` and Mistral-7B, labelled as offline snapshots; `NEUROLOCK_HF_OFFLINE=1` skips the network.
2. CORS accepts private-LAN origins by default (`CORS_ALLOW_LAN=false` disables it) so phones can call the API.
