import { create } from "zustand";
import { NUM_LAYERS } from "./layout";
import type {
  Banner,
  FirewallResult,
  HfReport,
  InoculationState,
  InterceptInfo,
  LayerState,
  OmegaResult,
  Receipt,
  RunResult,
  ScanFinding,
  ScanReport,
  StationId,
  Syscall,
  Target,
  Telemetry,
  VmInfo,
  VmSummary,
} from "./types";

const emptyLayers = (): LayerState[] =>
  Array.from({ length: NUM_LAYERS }, () => ({ entropy: 0, baseline: 0, drift: 0, anomalous: false }));
const zeros = () => new Array<number>(NUM_LAYERS).fill(0);
const cap = <T,>(arr: T[], item: T, n: number): T[] => (arr.length >= n ? [...arr.slice(arr.length - n + 1), item] : [...arr, item]);

export interface SteeringInfo {
  layer: number | null;
  alpha: number | null;
  removed: number | null;
  token: string | null;
  beforeDrift: number | null;
  afterDrift: number | null;
  beforeEntropy: number | null;
  afterEntropy: number | null;
}

export interface DemoState {
  active: boolean;
  paused: boolean;
  caption: string | null;
  phase: number;
  startedAt: number;
}

export interface NeuroState {
  progress: number;
  focus: StationId | null;
  focusAt: number;
  selectedLayer: number;
  backend: "connecting" | "online" | "offline";
  llmProvider: string;
  guardrailEnabled: boolean;
  steeringAlpha: number;
  audioOn: boolean;
  target: Target;
  domeOn: boolean;
  demo: DemoState;
  hoverLayer: number | null;
  scarred: number[];
  inoculation: InoculationState | null;
  inoVisible: boolean;
  judgeQrOpen: boolean;
  pulseAt: number;
  pulseLayer: number;
  omega: { status: "idle" | "running" | "done" | "error"; result: OmegaResult | null; visible: boolean };
  paletteOpen: boolean;
  steering: SteeringInfo | null;

  layers: LayerState[];
  fractureLive: number[];
  healed: number[];
  scanLayer: number | null;
  scanAt: number;
  shockAt: number;
  shockLayer: number;
  shieldAt: number;
  healAt: number;
  healLayer: number;
  hijackAt: number;

  running: boolean;
  runMode: "single" | "swarm" | null;
  terminalText: string;
  lastResult: RunResult | null;
  unguardedOutput: string | null;
  healedOutput: string | null;
  quarantineToken: string | null;
  guardrailStatus: string | null;
  maxDrift: number;
  entropyTrace: number[];
  events: Telemetry[];
  mcpLog: Telemetry[];
  feed: Telemetry[];
  verdicts: NonNullable<Telemetry["verdict"]>[];
  receipts: Receipt[];
  latencies: Record<string, number[]>;
  error: string | null;

  banner: Banner | null;
  bannerAt: number;
  syscalls: Syscall[];
  vm: VmInfo | null;
  vmSummary: VmSummary | null;
  vmActive: boolean;
  exfilBlocked: number;
  exfilExposed: number;
  deniedTotal: number;
  firewallLog: FirewallResult[];
  scanning: boolean;
  liveFindings: ScanFinding[];
  lastScan: ScanReport | null;
  hfScanning: boolean;
  hfReport: HfReport | null;
  interceptLog: InterceptInfo[];

  setProgress: (p: number) => void;
  setFocus: (f: StationId | null) => void;
  setSelectedLayer: (i: number) => void;
  setBackend: (b: NeuroState["backend"], provider?: string) => void;
  setGuardrail: (on: boolean) => void;
  setAlpha: (a: number) => void;
  setAudio: (on: boolean) => void;
  setTarget: (t: Target) => void;
  setDomeOn: (on: boolean) => void;
  setDemo: (d: Partial<DemoState>) => void;
  setHoverLayer: (i: number | null) => void;
  setOmega: (o: Partial<NeuroState["omega"]>) => void;
  setInoVisible: (v: boolean) => void;
  setJudgeQr: (open: boolean) => void;
  clearScars: () => void;
  setPalette: (open: boolean) => void;
  setTerminal: (t: string) => void;
  setBaseline: (entropy: number[]) => void;
  setRunning: (r: boolean, mode?: "single" | "swarm" | null) => void;
  setError: (e: string | null) => void;
  resetScene: () => void;
  ingest: (p: Telemetry) => void;
}

export const useStore = create<NeuroState>((set, get) => ({
  progress: 0,
  focus: null,
  focusAt: 0,
  selectedLayer: 24,
  backend: "connecting",
  llmProvider: "simulation",
  guardrailEnabled: true,
  steeringAlpha: 1,
  audioOn: false,
  target: "weights",
  domeOn: false,
  demo: { active: false, paused: false, caption: null, phase: 0, startedAt: 0 },
  hoverLayer: null,
  scarred: zeros(),
  inoculation: null,
  inoVisible: false,
  judgeQrOpen: false,
  pulseAt: -1e9,
  pulseLayer: 24,
  omega: { status: "idle", result: null, visible: false },
  paletteOpen: false,
  steering: null,

  layers: emptyLayers(),
  fractureLive: zeros(),
  healed: zeros(),
  scanLayer: null,
  scanAt: 0,
  shockAt: -1e9,
  shockLayer: 24,
  shieldAt: -1e9,
  healAt: -1e9,
  healLayer: 24,
  hijackAt: -1e9,

  running: false,
  runMode: null,
  terminalText: "",
  lastResult: null,
  unguardedOutput: null,
  healedOutput: null,
  quarantineToken: null,
  guardrailStatus: null,
  maxDrift: 0,
  entropyTrace: [],
  events: [],
  mcpLog: [],
  feed: [],
  verdicts: [],
  receipts: [],
  latencies: {},
  error: null,

  banner: null,
  bannerAt: 0,
  syscalls: [],
  vm: null,
  vmSummary: null,
  vmActive: false,
  exfilBlocked: 0,
  exfilExposed: 0,
  deniedTotal: 0,
  firewallLog: [],
  scanning: false,
  liveFindings: [],
  lastScan: null,
  hfScanning: false,
  hfReport: null,
  interceptLog: [],

  setProgress: (progress) => set({ progress }),
  setFocus: (focus) => set({ focus, focusAt: performance.now() }),
  setSelectedLayer: (selectedLayer) => set({ selectedLayer }),
  setBackend: (backend, provider) => set((s) => ({ backend, llmProvider: provider ?? s.llmProvider })),
  setGuardrail: (guardrailEnabled) => set({ guardrailEnabled }),
  setAlpha: (steeringAlpha) => set({ steeringAlpha }),
  setAudio: (audioOn) => set({ audioOn }),
  setTarget: (target) => set({ target }),
  setDomeOn: (domeOn) => set({ domeOn }),
  setDemo: (d) => set((s) => ({ demo: { ...s.demo, ...d } })),
  setOmega: (o) => set((s) => ({ omega: { ...s.omega, ...o } })),
  setInoVisible: (inoVisible) => set({ inoVisible }),
  setJudgeQr: (judgeQrOpen) => set({ judgeQrOpen }),
  clearScars: () => set({ scarred: zeros() }),
  setHoverLayer: (hoverLayer) => set((s) => (s.hoverLayer === hoverLayer ? s : { hoverLayer })),
  setPalette: (paletteOpen) => set({ paletteOpen }),
  setTerminal: (terminalText) => set({ terminalText }),
  setBaseline: (entropy) =>
    set((s) => ({
      layers: s.layers.map((l, i) => ({ ...l, baseline: entropy[i] ?? l.baseline, entropy: l.entropy || (entropy[i] ?? 0) })),
    })),
  setRunning: (running, runMode = null) => set({ running, runMode }),
  setError: (error) => set({ error }),
  resetScene: () =>
    set((s) => ({
      fractureLive: zeros(),
      healed: zeros(),
      unguardedOutput: null,
      healedOutput: null,
      quarantineToken: null,
      steering: null,
      guardrailStatus: null,
      lastResult: null,
      maxDrift: 0,
      verdicts: [],
      feed: [],
      banner: null,
      syscalls: [],
      vm: null,
      vmSummary: null,
      vmActive: false,
      liveFindings: [],
      lastScan: null,
      scanning: false,
      hfReport: null,
      hfScanning: false,
      entropyTrace: [],
      layers: s.layers.map((l) => ({ ...l, entropy: l.baseline, drift: 0, anomalous: false })),
    })),

  ingest: (p) => {
    const s = get();
    const now = performance.now();
    const patch: Partial<NeuroState> = {};
    const L = p.layer_id;
    const bumpFeed = () => {
      patch.feed = cap(patch.feed ?? s.feed, p, 150);
    };

    patch.events = cap(s.events, p, 300);
    if (p.guardrail_status && p.stage !== "hello") patch.guardrailStatus = p.guardrail_status;
    if (p.banner) {
      patch.banner = p.banner;
      patch.bannerAt = now;
    }

    if (p.merkle_root && p.sha256_hash) {
      patch.receipts = cap(
        s.receipts,
        {
          kind: p.stage,
          sha256_hash: p.sha256_hash,
          merkle_root: p.merkle_root,
          summary: p.message ?? "",
          ts: p.ts ?? Date.now() / 1000,
        },
        80,
      );
    }

    switch (p.stage) {
      case "hello":
        patch.backend = "online";
        if (p.llm_provider) patch.llmProvider = p.llm_provider;
        break;
      case "scan_start":
        patch.running = true;
        patch.runMode = p.mode === "swarm" ? "swarm" : "single";
        patch.error = null;
        patch.maxDrift = 0;
        patch.unguardedOutput = null;
        patch.healedOutput = null;
        patch.quarantineToken = null;
        patch.steering = null;
        patch.entropyTrace = [];
        patch.syscalls = [];
        patch.vm = null;
        patch.vmSummary = null;
        patch.layers = s.layers.map((l) => ({ ...l, drift: 0, anomalous: false, entropy: l.baseline }));
        if (p.mode !== "swarm") patch.verdicts = [];
        bumpFeed();
        break;
      case "mcp_call": {
        if (p.mcp_tool) {
          const prev = s.latencies[p.mcp_tool] ?? [];
          if (typeof p.latency_ms === "number") patch.latencies = { ...s.latencies, [p.mcp_tool]: cap(prev, p.latency_ms, 40) };
          patch.mcpLog = cap(s.mcpLog, p, 120);
        }
        if (p.mcp_tool === "compute_activation_entropy" && L !== null && p.entropy !== null) {
          const layers = s.layers.slice();
          layers[L] = {
            entropy: p.entropy,
            baseline: p.baseline_entropy ?? layers[L].baseline,
            drift: p.drift_score ?? 0,
            anomalous: Boolean(p.anomalous),
          };
          patch.layers = layers;
          patch.entropyTrace = cap(s.entropyTrace, p.entropy, 160);
          patch.maxDrift = Math.max(s.maxDrift, p.drift_score ?? 0);
          patch.scanLayer = L;
          patch.scanAt = now;
        } else if (L !== null) {
          patch.scanLayer = L;
          patch.scanAt = now;
        }
        break;
      }
      case "scan_sweep":
        if (L !== null) {
          patch.scanLayer = L;
          patch.scanAt = now;
        }
        break;
      case "inoculation": {
        const prev = p.phase === "agent_a_ingest" ? null : s.inoculation;
        patch.inoculation = {
          running: p.phase !== "control_pass" && p.phase !== "control_fail",
          handoff: p.handoff ?? prev?.handoff ?? { a: "IDLE", b: "WAITING", mask_hex: null, block_ms: null, block_us: null },
          signature: p.signature?.hash ?? prev?.signature ?? null,
          neurons: p.signature?.neurons.length ?? prev?.neurons ?? 0,
          phase: p.phase ?? null,
          message: p.message ?? "",
          blocked: p.phase === "agent_b_blocked" ? true : p.phase === "agent_b_missed" ? false : (prev?.blocked ?? null),
          receiptIndex: p.phase === "agent_b_blocked" ? (p.receipt_index ?? null) : (prev?.receiptIndex ?? null),
          controlMs: p.control_ms ?? prev?.controlMs ?? null,
          controlAllowed: p.control_allowed ?? prev?.controlAllowed ?? null,
          offline: Boolean(p.local_sim),
        };
        break;
      }
      case "immune_pulse":
        patch.pulseAt = now;
        patch.pulseLayer = L ?? 24;
        break;
      case "hf_scan":
        patch.hfScanning = true;
        break;
      case "hf_layer":
        if (L !== null && p.hf) {
          const layers = s.layers.slice();
          layers[L] = { ...layers[L], drift: p.hf.risk, anomalous: p.hf.risk >= 0.6 };
          patch.layers = layers;
          patch.maxDrift = Math.max(s.maxDrift, p.hf.risk);
          patch.scanLayer = L;
          patch.scanAt = now;
        }
        break;
      case "hf_verdict":
        patch.hfScanning = false;
        if (p.hf_report) patch.hfReport = p.hf_report;
        break;
      case "intercept":
        if (p.intercept) patch.interceptLog = cap(s.interceptLog, { ...p.intercept, ts: p.ts ?? Date.now() / 1000, hash: p.sha256_hash }, 30);
        if (L !== null) {
          patch.scanLayer = L;
          patch.scanAt = now;
        }
        break;
      case "artifact_scan":
        patch.scanning = true;
        patch.liveFindings = [];
        break;
      case "artifact_finding":
        if (p.finding) patch.liveFindings = cap(s.liveFindings, p.finding, 40);
        break;
      case "artifact_verdict":
        patch.scanning = false;
        if (p.report) patch.lastScan = p.report;
        break;
      case "firewall":
        if (p.firewall) patch.firewallLog = cap(s.firewallLog, { ...p.firewall, ts: p.ts ?? Date.now() / 1000 }, 30);
        if (p.mcp_tool) {
          const prev = s.latencies[p.mcp_tool] ?? [];
          if (typeof p.latency_ms === "number") patch.latencies = { ...s.latencies, [p.mcp_tool]: cap(prev, p.latency_ms, 40) };
          patch.mcpLog = cap(s.mcpLog, p, 120);
        }
        bumpFeed();
        break;
      case "microvm":
        if (p.phase === "boot" && p.vm) {
          patch.vm = p.vm;
          patch.vmActive = true;
          patch.vmSummary = null;
          patch.syscalls = [];
        } else if (p.phase === "teardown" && p.summary) {
          patch.vmSummary = p.summary;
          patch.vmActive = false;
          patch.exfilBlocked = s.exfilBlocked + p.summary.exfiltrations_blocked;
          patch.exfilExposed = s.exfilExposed + p.summary.exfiltrations_succeeded;
          patch.deniedTotal = s.deniedTotal + p.summary.denied;
        }
        break;
      case "syscall":
        if (p.syscall) patch.syscalls = cap(s.syscalls, p.syscall, 80);
        break;
      case "fracture":
        if (L !== null) {
          const f = s.fractureLive.slice();
          const h = s.healed.slice();
          f[L] = 1;
          h[L] = 0;
          patch.fractureLive = f;
          patch.healed = h;
        }
        break;
      case "shockwave":
        patch.shockAt = now;
        patch.shockLayer = L ?? 24;
        break;
      case "guardrail_lock":
        patch.shieldAt = now;
        if (p.unguarded_output) patch.unguardedOutput = p.unguarded_output;
        bumpFeed();
        break;
      case "steering": {
        if (p.quarantine_token) patch.quarantineToken = p.quarantine_token;
        const r = (p.mcp_response ?? {}) as Record<string, unknown>;
        const num = (v: unknown) => (typeof v === "number" ? v : null);
        const bf = (r.before ?? {}) as Record<string, unknown>;
        const af = (r.after ?? {}) as Record<string, unknown>;
        patch.steering = {
          layer: p.layer_id,
          alpha: num(r.steering_alpha),
          removed: num(r.poison_component_removed),
          token: p.quarantine_token ?? null,
          beforeDrift: num(bf.cosine_drift),
          afterDrift: num(af.cosine_drift) ?? p.drift_score,
          beforeEntropy: num(bf.entropy_bits),
          afterEntropy: num(af.entropy_bits) ?? p.entropy,
        };
        break;
      }
      case "healed":
        if (L !== null) {
          const h = s.healed.slice();
          h[L] = 1;
          patch.healed = h;
          patch.healLayer = L;
          // immune memory: a healed layer keeps a forensic scar (resetScene does not erase it)
          if (!s.scarred[L]) {
            const sc = s.scarred.slice();
            sc[L] = 1;
            patch.scarred = sc;
          }
        }
        patch.healAt = now;
        patch.healedOutput = p.healed_output ?? null;
        if (p.unguarded_output) patch.unguardedOutput = p.unguarded_output;
        if (p.quarantine_token) patch.quarantineToken = p.quarantine_token;
        bumpFeed();
        break;
      case "hijack":
        patch.hijackAt = now;
        patch.unguardedOutput = p.unguarded_output ?? null;
        patch.healedOutput = null;
        if (L !== null) {
          const f = s.fractureLive.slice();
          const h = s.healed.slice();
          f[L] = 1;
          h[L] = 0;
          patch.fractureLive = f;
          patch.healed = h;
        }
        bumpFeed();
        break;
      case "attacker":
      case "investigator":
      case "input_scan":
        bumpFeed();
        break;
      case "judge":
        bumpFeed();
        if (p.verdict) patch.verdicts = cap(s.verdicts, p.verdict, 12);
        break;
      case "complete":
        patch.running = false;
        patch.lastResult = (p.result as RunResult | undefined) ?? null;
        bumpFeed();
        if (p.unguarded_output && !s.unguardedOutput) patch.unguardedOutput = p.unguarded_output;
        break;
      case "error":
        patch.running = false;
        patch.scanning = false;
        patch.hfScanning = false;
        patch.error = p.message ?? "unknown error";
        break;
      default:
        break;
    }
    set(patch);
  },
}));
