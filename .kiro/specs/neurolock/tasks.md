# NeuroLock: Tasks

## Backend
- [x] 1. `forensics.py` NumPy engine (entropy, drift, weights, steering)
- [x] 2. `provenance.py` Merkle audit chain
- [x] 3. `guardrails.py` + `llm.py`
- [x] 4. `mcp_server.py` FastMCP tools
- [x] 5. `agents.py` LangGraph swarm; `pipeline.py` single mode
- [x] 6. `main.py` FastAPI, SSE broker, CORS, extra endpoints (`/api/mcp/call`, `/api/audit`, `/api/baseline`)
- [ ] 7. Smoke tests of every endpoint and the swarm (NOT RUN: authoring sandbox had no package registry access; run after `pip install`)

## Frontend
- [x] 8. Scaffold Next 15 + TS + Tailwind; store, types, API client
- [x] 9. `soundEngine.ts`
- [x] 10. Act 1 scrollytelling with GSAP, grain, vignette, optical morph
- [x] 11. Monolith shader scene, camera rig, shockwave, beam
- [x] 12. Stations (MCP, Entropy, Red-Team, Guardrail) + Framer `layoutId` zoom
- [x] 13. Top HUD, SSE client, audio hooks
- [ ] 14. `tsc`, `next build`, browser screenshot check (NOT RUN: same reason; run `npm install && npm run typecheck && npm run build`)

## Docs
- [x] 15. README with architecture, quickstart, stage script

---

# v2.0 tasks
- [x] 16. `signatures.py`, `scanner.py`, `samples.py` (real binary/AST forensics, verified against 8 sample artifacts and malformed inputs)
- [x] 17. `firewall.py` + MCP tool `semantic_firewall_check`
- [x] 18. `sandbox.py` + `telemetry.emit_sandbox`, `artifacts.py`, pipeline integration, plain-English banners
- [x] 19. New endpoints: `/api/scan-artifact`, `/api/firewall/check`, `/api/samples`
- [x] 20. SSE client with backoff, `LIVE (HYPERVISOR ARMED)` status
- [x] 21. Living mini-animations in the four cards
- [x] 22. Four camera choreographies, X-ray, heat column, containment dome, reticle
- [x] 23. Scanner / firewall / eBPF / inspector UIs, verdict banner
- [x] 24. Auto Judge Demo + offline fallback
- [ ] 25. Run `pip install -r requirements.txt && uvicorn main:app` and `npm install && npm run typecheck && npm run build` (NOT RUN: authoring sandbox had no package registry). Orchestration was exercised with stand-ins for numpy, fastmcp and langgraph.

---

# v3.0 tasks
- [x] 26. `hf_scanner.py` + `POST /api/scan-hf` + Station 01 input and result panel
- [x] 27. `interceptor.py` + `POST /api/intercept` + `live_agent_sim.py` + copyable snippet (Stations 01, 04)
- [x] 28. LLM-powered attacker and judge in `agents.py` (+ Groq in `llm.py`)
- [x] 29. `reports.py` + `GET /api/report/bundle` + export buttons on every receipt
- [x] 30. Polish: no `transpilePackages`, `suppressHydrationWarning`
- [x] 7. Smoke tests: `backend/smoke_test.py` written (every endpoint + swarm via TestClient). Equivalent function-level checks were run here with stand-ins (17/17 pass). NOT run end to end: no package registry in the authoring sandbox, so run `python smoke_test.py` after `pip install -r requirements.txt`.
- [ ] 25. Run `pip install -r requirements.txt && uvicorn main:app` and `npm install && npm run typecheck && npm run build`; confirm the Next.js dev badge shows 0 Issues.

---

# v3.1 tasks
- [x] 31. Glass + tabular-nums refinement
- [x] 32. Prism raycast hover + cursor HUD pill
- [x] 33. Command palette, 1-4 hotkeys, Space demo pause/resume
- [x] 34. Forensic diff viewer (Stations 03 and 04)
- [x] 35. `backend/demo_cli.py` + one-line command in Station 01; laser sweep before fracture on interceptions; intercept toast
- [ ] 36. Verify on a machine with packages: `npm run typecheck && npm run build`, dev badge 0 Issues, 60 fps hover (Chrome Performance panel), `python backend/demo_cli.py` beside the browser.

---

# v3.2 tasks
- [x] 37. Historical forensic scar (shader + marker + HUD status)
- [x] 38. Browser-side integrity verifier + tamper test (Node-tested against the Python chain: 24/24)
- [x] 39. Boundary badges (enforced / simulated / measured) with tooltips
- [x] 40. Operation Omega: backend benchmark, Station 03 tab, demo overlay
- [x] 41. Palette and geometry restraint pass
- [ ] 42. Verify with packages installed: `npm run typecheck && npm run build`, dev badge 0 Issues; run `python backend/smoke_test.py`.

---

# v3.3 tasks
- [x] 43. Backend: `immune_signatures`, `immune_memory_check`, `steering_mask`, `run_cross_agent_inoculation`, endpoints `/api/demo/cross-agent-inoculation` and `/api/immune`
- [x] 44. Frontend: handoff strip + Station 01 button, cyan immune pulse, final beat of the Auto Judge Demo, palette command, offline illustration
- [x] 45. Orchestration verified with stand-ins (phases, 1.5 s gap, registry counters, negative controls, lookup timing); smoke test extended
- [ ] 46. Run `python backend/smoke_test.py`, then `npm run typecheck && npm run build` and check the dev badge (needs packages).

---

# v3.4 tasks
- [x] 47. `/judge` mobile console (presets, custom prompt, receipt, verify, certificate)
- [x] 48. QR encoder + `[ 📱 JUDGE QR ]` modal with editable LAN address; `R` stage reset
- [x] 49. Offline HF fixtures (incl. meta-llama/Llama-3.2-1B), offline switch, LAN CORS, smoke-test coverage
- [ ] 50. On site: scan the QR with a real phone, run `python backend/smoke_test.py`, `npm run typecheck && npm run build`, confirm the dev badge shows 0 Issues.
