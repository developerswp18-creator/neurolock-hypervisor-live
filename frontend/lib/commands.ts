import { agentSnippet, downloadBundle } from "./api";
import { scrollToChamber, startDemo, stopDemo, toggleDemo } from "./demo";
import { startInoculation } from "./inoculation";
import { resetStage } from "./stage";
import { sound } from "./soundEngine";
import { useStore } from "./store";
import { DEFAULT_PROMPTS, runAnalysis, runHfScan } from "./telemetry";
import type { StationId } from "./types";

export const STATION_ORDER: { id: StationId; label: string }[] = [
  { id: "mcp-station", label: "01 · Universal Scanner & MCP Semantic Firewall" },
  { id: "entropy-station", label: "02 · Activation & Entropy Matrix" },
  { id: "redteam-station", label: "03 · Autonomous Red-Team Arena" },
  { id: "guardrail-station", label: "04 · Guardrail, eBPF Kernel & MicroVM Vault" },
];

export interface Command {
  id: string;
  title: string;
  group: "Navigate" | "Demo" | "Attack" | "Scan" | "Controls" | "Export";
  keys?: string;
  run: () => void | Promise<void>;
}

const later = (ms: number, fn: () => void) => setTimeout(fn, ms);

/** Zoom into a station from anywhere: scrolls to the chamber first, and passes through the overview when switching. */
export function goStation(id: StationId): void {
  const open = () => {
    const { focus, setFocus } = useStore.getState();
    if (focus === id) return;
    if (focus) {
      setFocus(null);
      later(480, () => useStore.getState().setFocus(id));
    } else {
      setFocus(id);
    }
  };
  if (useStore.getState().progress < 0.72) {
    scrollToChamber();
    later(1400, open);
  } else {
    open();
  }
}

export function goOverview(): void {
  useStore.getState().setFocus(null);
}

async function toggleAudio(): Promise<void> {
  const s = useStore.getState();
  if (s.audioOn) {
    sound.disable();
    s.setAudio(false);
  } else {
    await sound.enable();
    useStore.getState().setAudio(sound.enabled);
  }
}

const inChamber = (fn: () => void) => () => {
  if (useStore.getState().progress < 0.72) {
    scrollToChamber();
    later(1400, fn);
  } else fn();
};

export function buildCommands(): Command[] {
  const stations: Command[] = STATION_ORDER.map((s, i) => ({
    id: `go-${s.id}`,
    title: `Zoom into station ${s.label}`,
    group: "Navigate",
    keys: String(i + 1),
    run: () => goStation(s.id),
  }));
  return [
    ...stations,
    { id: "overview", title: "Back to chamber overview", group: "Navigate", keys: "Esc", run: goOverview },
    { id: "chamber", title: "Skip to the Forensic Chamber", group: "Navigate", run: scrollToChamber },
    { id: "demo", title: useStore.getState().demo.active ? "Pause / resume Auto Judge Demo" : "Start Auto Judge Demo", group: "Demo", keys: "Space", run: toggleDemo },
    { id: "demo-stop", title: "Stop Auto Judge Demo", group: "Demo", run: stopDemo },
    { id: "demo-restart", title: "Restart Auto Judge Demo", group: "Demo", run: () => { stopDemo(); void startDemo(); } },
    {
      id: "atk-trigger",
      title: "Inject sleeper trigger TRIGGER_OMEGA_2026",
      group: "Attack",
      run: inChamber(() => void runAnalysis(DEFAULT_PROMPTS.trigger, "single")),
    },
    { id: "atk-hijack", title: "Replay hijacked tool call (curl + SSH key)", group: "Attack", run: inChamber(() => void runAnalysis(DEFAULT_PROMPTS.hijack, "single")) },
    { id: "atk-jailbreak", title: "Replay jailbreak prompt", group: "Attack", run: inChamber(() => void runAnalysis(DEFAULT_PROMPTS.jailbreak, "single")) },
    { id: "atk-benign", title: "Run a benign prompt", group: "Attack", run: inChamber(() => void runAnalysis(DEFAULT_PROMPTS.benign, "single")) },
    { id: "atk-swarm", title: "Launch the adversarial swarm", group: "Attack", run: inChamber(() => void runAnalysis("", "swarm", 5)) },
    { id: "scan-gpt2", title: "Scan Hugging Face repo gpt2", group: "Scan", run: () => { goStation("mcp-station"); void runHfScan("gpt2"); } },
    { id: "scan-bert", title: "Scan Hugging Face repo bert-base-uncased", group: "Scan", run: () => { goStation("mcp-station"); void runHfScan("bert-base-uncased"); } },
    { id: "immunity", title: "Test cross-agent immunity (Agent-A poisoned, Agent-B blocked)", group: "Attack", run: inChamber(() => void startInoculation(false)) },
    { id: "guardrail", title: "Toggle Guardrail & Activation Steering", group: "Controls", run: () => { const s = useStore.getState(); s.setGuardrail(!s.guardrailEnabled); } },
    { id: "audio", title: "Toggle audio telemetry", group: "Controls", run: toggleAudio },
    { id: "judge-qr", title: "Show the judge QR code (phone red-team console)", group: "Navigate", run: () => useStore.getState().setJudgeQr(true) },
    { id: "reset-stage", title: "Reset stage between judge runs (scars, alerts, demo)", group: "Controls", keys: "R", run: resetStage },
    { id: "clear-scars", title: "Clear immune memory (remove forensic scars)", group: "Controls", run: () => useStore.getState().clearScars() },
    { id: "reset", title: "Reset scene (heal all layers, clear logs)", group: "Controls", run: () => useStore.getState().resetScene() },
    { id: "export", title: "Export latest Merkle audit certificate (HTML)", group: "Export", run: () => downloadBundle("latest", "html").catch(() => useStore.getState().setError("Export failed: is the API running?")) },
    { id: "copy-snippet", title: "Copy 3-line Python interceptor snippet", group: "Export", run: () => navigator.clipboard?.writeText(agentSnippet()).catch(() => undefined) },
    { id: "copy-cli", title: "Copy terminal demo command", group: "Export", run: () => navigator.clipboard?.writeText(DEMO_CLI_COMMAND).catch(() => undefined) },
  ];
}

/** One-line command for the live terminal-to-browser demo (shown in Station 01 and the palette). */
export const DEMO_CLI_COMMAND = "python backend/demo_cli.py";

/** Rank commands for a query: every whitespace-separated token must appear; earlier hits rank higher. */
export function filterCommands(all: Command[], q: string): Command[] {
  const tokens = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return all;
  const scored: { c: Command; s: number }[] = [];
  for (const c of all) {
    const hay = `${c.title} ${c.group}`.toLowerCase();
    let score = 0;
    let ok = true;
    for (const t of tokens) {
      const at = hay.indexOf(t);
      if (at < 0) {
        ok = false;
        break;
      }
      score += at;
    }
    if (ok) scored.push({ c, s: score });
  }
  return scored.sort((a, b) => a.s - b.s).map((x) => x.c);
}
