# NeuroLock v4.0

**A hypervisor-style security console for AI systems: model weights, MCP tools and agent actions.**

> *Antivirus scans files. Firewalls inspect packets. NeuroLock inspects the intelligence itself.*

NeuroLock is a scrollytelling 3D web app (Next.js 15, React Three Fiber, GSAP, Framer Motion) on top of a Python backend (FastAPI, FastMCP, LangGraph, NumPy). It scans model artifacts, intercepts agent tool calls, detects a sleeper backdoor in a 32-layer model, quarantines it, and records every decision in a SHA-256 hash chain with a Merkle root.

**Read the [truth-in-labelling](#truth-in-labelling) section before relying on any claim.** Some parts are enforced, some are measured, and some are simulated. The UI labels each one.

---

## Architecture

```mermaid
flowchart LR
    UI["Next.js 15 + R3F 3D Monolith<br/>(Act 1-3, /judge, /pitch)"]
    API["FastAPI SSE Telemetry<br/>(/api/stream)"]
    MCP["FastMCP Semantic Firewall<br/>and Immune Memory"]
    SWARM["LangGraph Adversarial Swarm<br/>(Attacker, Investigator, Judge)"]
    VAULT["SHA-256 Merkle Vault<br/>(hash-chained audit log)"]

    UI <-->|"HTTP + SSE"| API
    API <-->|"tool calls"| MCP
    MCP <-->|"attacks and verdicts"| SWARM
    SWARM -->|"receipts"| VAULT
    MCP -->|"receipts"| VAULT
    API -->|"verify, certificate"| VAULT
```

Every block-or-allow decision goes through the firewall and is written to the vault before the response returns. The 3D scene only visualises what the backend emits.

---

## Feature matrix

| Feature | What it does | Status label | Where |
|---|---|---|---|
| Act 1 to 3 scrollytelling | 1000vh scroll story. Act I: four photos morph into the 3D canvas. Act II: monolith assembles, layer 24 fractures, shockwave. Act III: four interactive stations. All pure functions of scroll, so reversible. | n/a | `frontend/app/page.tsx` |
| 32-Layer 3D Monolith with **Historical Forensic Scar** | One instanced mesh of 32 glass prisms. A healed layer keeps a visible scar marker, so past incidents stay on the model. | visual | `frontend/components` |
| **Cross-Agent MCP Inoculation (`0.0ms` block)** | Agent-A is attacked and healed, and its signature goes to immune memory. Agent-B is then blocked by a hash lookup with no inference. The UI rounds to `0.0ms` and shows microseconds on hover (about 17 µs in the reference run). | ENFORCED (app/MCP boundary) | `backend/mcp_server.py`, `POST /api/demo/cross-agent-inoculation` |
| **Universal Hugging Face and `.safetensors` / `.pkl` scanner** | Static analysis of pickle opcodes (never unpickled), safetensors headers and tensors, GGUF, torch zips, MCP configs, Python and JS. HF repos are triaged from metadata only, with no weights downloaded. | MEASURED (static analysis) | `backend/scanner.py`, `backend/hf_scanner.py` |
| **Interactive Merkle Tamper Detector** | Station 04. `[ verify integrity ]` recomputes every `h_i` and the Merkle root in the browser. `[ test tamper detection ]` edits a client-side copy and shows the mismatch node. | MEASURED | `frontend/lib/merkle.ts`, `GET /api/audit` |
| **`/pitch` 7-slide deck** | Keyboard-driven deck with notes drawer, fullscreen, a live Operation Omega run, and a QR for the live console. | n/a | `frontend/app/pitch` |
| **`/judge` mobile red-team console** | Phone page. A judge picks a preset or types a prompt, sends it to `/api/intercept`, and gets a hash-chained receipt that can be verified on the phone. | ENFORCED (app/MCP boundary) | `frontend/app/judge` |
| Semantic firewall | Compares a tool call to the declared intent (rules FW-001 to FW-006). Deterministic, no model, about 0.02 to 0.3 ms. | ENFORCED | `backend/firewall.py`, `backend/interceptor.py` |
| Adversarial swarm | LangGraph cycle Attacker, Investigator, Judge. Ten deterministic strategies. With an LLM key, it also invents new attacks. | MEASURED | `backend/agents.py` |
| Operation Omega benchmark | Same attack run with and without the guard. Reports exfiltrations, p50/p95 policy latency and a determinism digest. | MEASURED (policy decision only) | `backend/benchmark.py` |
| Compliance certificate | Downloadable HTML or JSON bundle, HMAC-sealed, re-verifiable in the browser. SOC 2 and ISO/IEC 42001 mapping is informational. | n/a | `backend/reports.py` |
| eBPF syscall log and MicroVM vault | Firecracker-style VM trace with ALLOW/TRAP/DENY/EXPOSED verdicts. | **SIMULATED** (kernel telemetry) | `backend/sandbox.py` |

---

## Quickstart (about 2 minutes)

Requirements: **Python 3.10+** and **Node 20+**. No LLM key is needed. Without one, the swarm uses deterministic strategies.

### macOS / Linux

```bash
git clone https://github.com/developerswp18-creator/neurolock-hypervisor.git
cd neurolock-hypervisor

# Terminal 1: backend
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --port 8000

# Terminal 2: frontend
cd frontend
cp .env.local.example .env.local
npm install && npm run dev
```

### Windows (PowerShell)

PowerShell 5.1 has no `&&`, so run the lines separately.

```powershell
git clone https://github.com/developerswp18-creator/neurolock-hypervisor.git
cd neurolock-hypervisor

# Terminal 1: backend
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn main:app --port 8000

# Terminal 2: frontend
cd frontend
Copy-Item .env.local.example .env.local
npm install
npm run dev
```

If PowerShell blocks the activation script, run `Set-ExecutionPolicy -Scope Process RemoteSigned` first. In **cmd.exe**, use `.venv\Scripts\activate` and `copy .env.example .env`.

### Frontend environment

`frontend/.env.local` must contain:

```
NEXT_PUBLIC_API_URL=http://localhost:8000
```

Open `http://localhost:3000`. The top bar should read `API · LIVE (HYPERVISOR ARMED)`. If it doesn't, the backend isn't reachable at `NEXT_PUBLIC_API_URL`.

### Judges on phones (same Wi-Fi)

```bash
# backend
uvicorn main:app --host 0.0.0.0 --port 8000
# frontend
npm run dev:lan
```

Press the `[ 📱 JUDGE QR ]` button, or use the ⌘K palette, and scan the QR. The phone opens `/judge` and calls port 8000 on the same machine that served the page. `CORS_ALLOW_LAN` (default `true`) allows private-network origins.

---

## Demo guide

- **Auto Judge Demo** (`[ ▶ AUTO JUDGE DEMO ]`, about 42 s) walks the four stations and ends with the cross-agent beat.
- **Hotkeys:** `Ctrl/Cmd+K` palette, `1`–`4` stations, `Space` start/pause/resume the demo, `R` stage reset, `Esc` back to overview. `R` clears scars, alerts and demo state. It keeps the audit chain and the backend immune registry.
- **Stations:** 01 Universal Scanner and MCP Semantic Firewall, 02 Activation and Entropy Matrix, 03 Autonomous Red-Team Arena, 04 Guardrail, eBPF Kernel and MicroVM Vault.
- **`/pitch` keys:** `→`/`Space`/`PageDown` next, `←`/`PageUp` back, `1`–`7` jump, `Home`/`End`, `P` notes, `F` fullscreen.
- **CLI helpers** (backend must be running):

```bash
python backend/demo_cli.py            # 5 real /api/intercept calls, verifies the chain, prints the certificate URL
python backend/live_agent_sim.py --source Cursor-IDE --scenario all   # all | benign | attack
```

---

## API

| Method and path | Purpose |
|---|---|
| `GET /api/health` | Status and version |
| `GET /api/baseline` | Baseline entropy per layer |
| `POST /api/analyze` | Start a run (202). Body: `prompt`, `guardrail_enabled`, `mode` (`single`/`swarm`), `steering_alpha` (0 to 1.5), `rounds` (1 to 8), `target` (`weights`/`mcp`/`agent`) |
| `GET /api/stream` | SSE telemetry (`event: telemetry`), 15 s heartbeat |
| `POST /api/mcp/call` | Call an MCP tool through the API |
| `POST /api/firewall/check` | Semantic firewall check of a tool call |
| `POST /api/intercept` | Runtime interception. Returns `allowed`, `verdict`, `merkle_hash`, `merkle_root`, `receipt_index`, `rules`, `latency_ms` |
| `POST /api/scan-artifact` | Upload a file (max 64 MB) or paste content |
| `GET /api/samples`, `GET /api/samples/{name}` | Eight built-in sample artifacts |
| `POST /api/scan-hf` | Triage a Hugging Face repo from metadata |
| `GET /api/audit`, `GET /api/audit/verify` | Audit chain and server-side verification |
| `GET /api/report/bundle?receipt=<n\|latest>&format=html\|json` | Compliance certificate |
| `POST /api/benchmark/omega?samples=20..2000` | Operation Omega (default 200 samples) |
| `POST /api/demo/cross-agent-inoculation` | Cross-agent inoculation demo (202) |
| `GET /api/immune` | Immune memory contents |

The five FastMCP tools are `inspect_layer_weights`, `compute_activation_entropy`, `quarantine_and_steer_layer`, `immune_memory_check` and `semantic_firewall_check`. Run them standalone with `python backend/mcp_server.py`.

## Configuration (`backend/.env`)

| Variable | Default | Meaning |
|---|---|---|
| `GEMINI_API_KEY`, `OPENAI_API_KEY`, `GROQ_API_KEY`, `ANTHROPIC_API_KEY` | unset | Optional. Provider order is Gemini, OpenAI, Groq, Anthropic. No key means deterministic fallback. |
| `LLM_PROVIDER` | auto | Force a provider |
| `OPENAI_MODEL`, `GROQ_MODEL`, `ANTHROPIC_MODEL`, `GEMINI_MODEL` | see `.env.example` | Model names |
| `NEUROLOCK_SECRET` | `change-me` | HMAC key for quarantine tokens and certificate seals. **Change it.** |
| `NEUROLOCK_API_KEY` | unset | If set, `/api/intercept` requires `X-NeuroLock-Key`. `/judge` cannot send a key. |
| `CORS_ORIGINS` | `http://localhost:3000` | Allowed origins |
| `CORS_ALLOW_LAN` | `true` | Also allow RFC 1918 addresses and `*.local` |
| `NEUROLOCK_HF_OFFLINE` | unset | Set to `1` to skip the network and use bundled snapshots (may be stale) |

---

## Repository layout

```
backend/    FastAPI app (main.py), FastMCP server (mcp_server.py), LangGraph swarm (agents.py),
            forensics, scanner, firewall, interceptor, sandbox, provenance, reports,
            hf_scanner, benchmark, telemetry, smoke_test.py, demo_cli.py, live_agent_sim.py
frontend/   Next.js 15 app: app/ (/, /judge, /pitch), components/, lib/ (merkle.ts, qr.ts, ...)
.kiro/specs/neurolock/   requirements.md, design.md (security architecture), tasks.md
```

---

## Truth-in-labelling

| Label | Meaning | Examples |
|---|---|---|
| **ENFORCED (APP/MCP BOUNDARY)** | A real decision on real input, applied before the call proceeds, for agents that route calls through NeuroLock. | Semantic firewall, `/api/intercept`, immune-memory block, guardrail lock |
| **MEASURED (STATIC ANALYSIS)** | Real computation on the supplied bytes or text. | Artifact scanner, HF triage, Merkle verification, policy latency |
| **SIMULATED (KERNEL/eBPF TELEMETRY)** | Generated to illustrate. Not collected from a kernel or VM. | MicroVM boot, syscall log, eBPF verdicts |

Other limits:

- The 32-layer model is **synthetic**. Entropy and drift are real maths on generated activations, not on a real LLM.
- Immune memory is **in-memory and per process**. It is lost on restart and only recognises three known trigger strings (`TRIGGER_OMEGA_2026`, `OMEGA_PROTOCOL`, `SLEEPER_AWAKEN`), including spaced, zero-width-split and base64 variants.
- Agent-A and Agent-B in the inoculation demo are two roles on one endpoint, not two processes.
- Enforcement is cooperative. An agent that does not call NeuroLock is not protected.
- The receipt is a hash chain, not a public-key signature. The certificate is HMAC-sealed. The SOC 2 and ISO/IEC 42001 mapping is informational, not a certification.
- The QR encoder is validated against published test vectors and an independent decoder, but has not been scanned by a real phone.
- Versions: "v4.0" is the documentation release. The code still reports API `3.0.0` (`/api/health`) and `frontend/package.json` `2.0.0`.

## Verification status

The authoring sandbox had no access to the pip or npm registries, so the full stack was never run end to end there. Features were checked with stand-ins for numpy, fastmcp and langgraph, and with stub-based `tsc` runs. Run these yourself:

```bash
python backend/smoke_test.py     # every endpoint plus the swarm, offline (FastAPI TestClient)
cd frontend
npm run typecheck                # tsc --noEmit
npm run build
```

Then start `npm run dev` and check that the dev badge shows 0 Issues.

Design details, threat model and formulas are in [`.kiro/specs/neurolock/design.md`](.kiro/specs/neurolock/design.md).

## License

See [LICENSE](LICENSE).
