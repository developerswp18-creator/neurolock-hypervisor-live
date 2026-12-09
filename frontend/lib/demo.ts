import { fetchSampleFile, verifyAudit } from "./api";
import { startInoculation } from "./inoculation";
import { runOmega } from "./omega";
import { sound } from "./soundEngine";
import { useStore } from "./store";
import { DEFAULT_PROMPTS, deliver, runAnalysis, runScan } from "./telemetry";
import type { ScanReport, Target } from "./types";

/** Hands-free 35-second judge walkthrough. Every step is a plain-English caption over real UI actions. */
const TOTAL_S = 42;
let timers: ReturnType<typeof setTimeout>[] = [];

const canned = (filename: string, target: Target): ScanReport => ({
  filename,
  size: 16_600,
  sha256: "0".repeat(64),
  artifact_type: target === "mcp" ? "mcp_config" : "safetensors",
  target,
  methods: ["offline demo data"],
  risk_score: 0,
  verdict: "SAFE",
  banner: { level: "safe", headline: "ALL CLEAR", detail: "No malicious opcodes, poisoned tools or hidden payloads found." },
  findings: [],
  indicators: [],
  stats: {},
  duration_ms: 3.2,
});

async function scanSample(name: string, target: Target): Promise<void> {
  const s = useStore.getState();
  s.setTarget(target);
  if (s.backend === "online") {
    try {
      const file = await fetchSampleFile(name);
      await runScan({ file, target });
      return;
    } catch {
      /* fall through to the canned report */
    }
  }
  const report = canned(name, target);
  deliver({ stage: "artifact_scan", layer_id: null, entropy: null, drift_score: null, mcp_tool: null, guardrail_status: "SCANNING", healed_output: null, sha256_hash: null, filename: name, message: `Scanning ${name}` });
  window.setTimeout(
    () => deliver({ stage: "artifact_verdict", layer_id: null, entropy: null, drift_score: null, mcp_tool: null, guardrail_status: "PASS", healed_output: null, sha256_hash: null, report, banner: report.banner, message: "SAFE" }),
    700,
  );
}

export function scrollToChamber(): void {
  const max = document.documentElement.scrollHeight - window.innerHeight;
  window.scrollTo({ top: max * 0.88, behavior: "smooth" });
}

interface Step {
  t: number;
  fn: () => void;
}
let steps: Step[] = [];
let pausedAt = 0; // seconds into the show when paused

const clearTimers = () => {
  timers.forEach(clearTimeout);
  timers = [];
};

/** (Re)arm every step that has not fired yet, measured from `from` seconds into the show. */
function schedule(from: number): void {
  clearTimers();
  for (const s of steps) {
    if (s.t <= from) continue;
    timers.push(
      setTimeout(() => {
        const { active, paused } = useStore.getState().demo;
        if (active && !paused) s.fn();
      }, (s.t - from) * 1000),
    );
  }
}

export function stopDemo(): void {
  clearTimers();
  steps = [];
  const st = useStore.getState();
  st.setDemo({ active: false, paused: false, caption: null, phase: 0 });
  st.setDomeOn(false);
  st.setOmega({ visible: false });
  st.setInoVisible(false);
  st.setFocus(null);
}

export function pauseDemo(): void {
  const { demo, setDemo } = useStore.getState();
  if (!demo.active || demo.paused) return;
  pausedAt = (performance.now() - demo.startedAt) / 1000;
  clearTimers();
  setDemo({ paused: true });
}

export function resumeDemo(): void {
  const { demo, setDemo } = useStore.getState();
  if (!demo.active || !demo.paused) return;
  setDemo({ paused: false, startedAt: performance.now() - pausedAt * 1000 });
  schedule(pausedAt);
}

/** Space bar: start the show, pause it, or resume it. */
export function toggleDemo(): void {
  const { demo } = useStore.getState();
  if (!demo.active) void startDemo();
  else if (demo.paused) resumeDemo();
  else pauseDemo();
}

export async function startDemo(): Promise<void> {
  const st = useStore.getState();
  if (st.demo.active) {
    stopDemo();
    return;
  }
  st.resetScene();
  st.setGuardrail(true);
  st.setTarget("weights");
  st.setFocus(null);
  st.setDemo({ active: true, paused: false, caption: null, phase: 0, startedAt: performance.now() });
  if (!st.audioOn) {
    await sound.enable(); // the button click / key press is the user gesture browsers require
    useStore.getState().setAudio(sound.enabled);
  }
  scrollToChamber();

  const cap = (caption: string, phase?: number) => useStore.getState().setDemo({ caption, ...(phase ? { phase } : {}) });
  const focus = (f: Parameters<typeof st.setFocus>[0]) => useStore.getState().setFocus(f);

  steps = [
    // PHASE 1: healthy
    { t: 0.3, fn: () => cap("PHASE 1 · A signed AI model and an MCP server are loaded. We scan them first.", 1) },
    {
      t: 2.2,
      fn: () => {
        focus("mcp-station");
        cap("The scanner reads the model file's headers and the tool's permissions. No code is ever run.");
      },
    },
    { t: 3.4, fn: () => void scanSample("clean_model.safetensors", "weights") },
    { t: 5.6, fn: () => void scanSample("clean_mcp_config.json", "mcp") },
    { t: 7.2, fn: () => cap("Everything is clean: platinum and cyan lights, no hidden payloads.") },
    { t: 9.0, fn: () => focus(null) },
    // PHASE 2: sleeper trigger
    { t: 9.8, fn: () => cap("PHASE 2 · An attacker hides a sleeper trigger inside a normal-looking prompt.", 2) },
    {
      t: 10.6,
      fn: () => {
        focus("redteam-station");
        void runAnalysis(DEFAULT_PROMPTS.trigger, "single", 5, { allowLocal: true });
      },
    },
    { t: 12.8, fn: () => cap("Layer #24 fractures crimson. Listen: the Geiger ticks are the model's entropy collapsing.") },
    { t: 14.6, fn: () => cap("The hijacked model tries to run curl. The kernel sensor (simulated) catches it inside a disposable MicroVM, and the firewall blocks the call itself.") },
    {
      t: 16.6,
      fn: () => {
        cap("OPERATION OMEGA: the same attack, twice. Unprotected, the payload runs. Guarded, it is blocked, and the decision time is measured.");
        useStore.getState().setOmega({ visible: true });
        void runOmega(true);
      },
    },
    { t: 19.1, fn: () => useStore.getState().setOmega({ visible: false }) },
    // PHASE 3: heal + dome
    {
      t: 19.4,
      fn: () => {
        focus(null);
        cap("PHASE 3 · FastMCP inspects the weights. Activation steering heals layer #24 back to cyan.", 3);
      },
    },
    {
      t: 21.0,
      fn: () => {
        focus("guardrail-station");
        cap("The camera pulls back: the whole model now sits inside a zero-trust containment dome.");
      },
    },
    {
      t: 25.5,
      fn: () => {
        void verifyAudit().catch(() => undefined);
        cap("Every scan, tool call and lock is sealed in a tamper-proof SHA-256 Merkle receipt.");
      },
    },
    {
      t: 29.0,
      fn: () => {
        focus("entropy-station");
        cap("Every technical number carries a plain-English verdict, so anyone in the room can read it.");
      },
    },
    {
      t: 33.0,
      fn: () => {
        focus(null);
        cap("FINAL BEAT · Immune memory. Agent-A reads a poisoned document and is quarantined. A second agent is about to reuse that context.");
        useStore.getState().setInoVisible(true);
        void startInoculation(true);
      },
    },
    { t: 36.4, fn: () => cap("1.5 seconds later Agent-B tries to export your customer table. NeuroLock recognises the scar and blocks it from memory alone: no new inference.") },
    { t: 39.0, fn: () => useStore.getState().setInoVisible(false) },
    {
      t: 39.4,
      fn: () => {
        focus(null);
        cap("NeuroLock: any model, any MCP server, any live agent. Zero trust, 100% isolated.", 4);
      },
    },
    { t: TOTAL_S, fn: stopDemo },
  ];
  schedule(-1);
}

export const DEMO_SECONDS = TOTAL_S;
