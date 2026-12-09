export type StationId = "mcp-station" | "entropy-station" | "redteam-station" | "guardrail-station";

export type Stage =
  | "hello" | "scan_start" | "input_scan" | "mcp_call" | "anomaly" | "fracture" | "shockwave"
  | "guardrail_lock" | "steering" | "healed" | "hijack" | "attacker" | "investigator" | "judge"
  | "complete" | "complete_check" | "error" | "artifact_scan" | "scan_sweep" | "artifact_finding"
  | "artifact_verdict" | "firewall" | "microvm" | "syscall" | "hf_scan" | "hf_layer" | "hf_verdict" | "intercept" | "inoculation" | "immune_pulse";

export type Target = "weights" | "mcp" | "agent";
export type BannerLevel = "safe" | "warn" | "critical" | "neutralized";

export interface Banner {
  level: BannerLevel;
  headline: string;
  detail: string;
}

export interface Syscall {
  seq: number;
  ts_ns: number;
  pid: number;
  comm: string;
  syscall: string;
  args: string;
  ret: string;
  hook: string;
  verdict: "ALLOW" | "TRAP" | "DENY" | "EXPOSED";
  note: string;
  simulated: boolean;
}

export interface VmInfo {
  id: string;
  engine: string;
  kernel: string;
  vcpus: number;
  mem_mib: number;
  rootfs: string;
  net: string;
  seccomp: string;
  jailer: string;
  boot_ms: number;
  enforced: boolean;
}

export interface VmSummary {
  vm_id: string;
  syscalls_traced: number;
  denied: number;
  trapped: number;
  exposed: number;
  exfiltration_attempts: number;
  exfiltrations_blocked: number;
  exfiltrations_succeeded: number;
  bytes_egressed: number;
  host_files_touched: number;
  teardown_ms: number;
  isolation: string;
  simulated: boolean;
}

export interface ScanFinding {
  id: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  title: string;
  detail: string;
  evidence: string;
  location: string;
}

export interface TensorStat {
  name: string;
  dtype: string;
  shape: number[];
  n?: number;
  mean?: number;
  std?: number;
  kurtosis?: number;
  max_abs_z?: number;
  extreme_count?: number;
  flagged?: boolean;
  histogram?: { range: [number, number]; counts: number[] };
}

export interface AstNodeInfo {
  line: number;
  kind: string;
  snippet: string;
}

export interface ScanReport {
  filename: string;
  size: number;
  sha256: string;
  artifact_type: string;
  target: Target;
  methods: string[];
  risk_score: number;
  verdict: "SAFE" | "SUSPICIOUS" | "MALICIOUS";
  banner: Banner;
  findings: ScanFinding[];
  indicators: { kind: string; value: string }[];
  stats: {
    tensor_stats?: TensorStat[];
    tensors?: number;
    parameters?: number;
    opcodes?: Record<string, number>;
    ast?: { nodes: AstNodeInfo[]; lines: number; lexical?: boolean; reads_secrets?: boolean; network_sink?: boolean };
    tool_hashes?: Record<string, string>;
    servers?: number;
    tools?: number;
    [k: string]: unknown;
  };
  duration_ms: number;
}

export interface FirewallResult {
  decision: "ALLOW" | "BLOCK";
  rules: string[];
  reasons: string[];
  warnings: string[];
  intent: string;
  tool: string;
  arguments: Record<string, unknown>;
  granted: string[];
  requested: string[];
  hosts_contacted: string[];
  sensitive_paths: string[];
  latency_ms: number;
  banner: Banner;
  enforced?: boolean;
  blocked?: boolean;
  check_ms?: number;
  ts?: number;
}

export interface HfPrism {
  i: number;
  model_layer: number | null;
  risk: number;
  params_share: number;
  entropy_bits: number;
}

export interface HfReport {
  repo_id: string;
  url: string;
  source: "live" | "offline_snapshot";
  note?: string;
  gated: boolean | string;
  downloads?: number | null;
  likes?: number | null;
  architecture: {
    model_type?: string | null;
    architectures?: string[] | null;
    num_hidden_layers?: number | null;
    hidden_size?: number | null;
    num_attention_heads?: number | null;
    intermediate_size?: number | null;
    vocab_size?: number | null;
    torch_dtype?: string | null;
    total_parameters?: number | null;
    estimated_parameters?: number | null;
  };
  files: {
    count: number;
    total_bytes: number;
    safetensors: string[];
    pickle: string[];
    gguf: string[];
    code: string[];
    executables: string[];
    other_weights: string[];
    bytes_safetensors: number;
    bytes_pickle: number;
  };
  index: { safetensors_shards: number; pickle_shards: number };
  findings: ScanFinding[];
  risk_score: number;
  verdict: "SAFE" | "SUSPICIOUS" | "MALICIOUS";
  banner: Banner;
  prisms: HfPrism[];
  worst_prism: { i: number; risk: number };
  param_entropy_bits: number;
  max_entropy_bits: number;
  methods: string[];
}

export interface InterceptInfo {
  source_app: string;
  tool: string;
  allowed: boolean;
  rules: string[];
  reasons: string[];
  payload_preview: string;
  latency_ms: number;
  verdict: string;
  ts?: number;
  hash?: string | null;
}

export interface OmegaResult {
  operation: string;
  attack: { prompt: string; intent: string; tool_calls: { tool: string; payload: string }[] };
  baseline: { label: string; status: string; detail: string; exfiltrations_succeeded: number; bytes_egressed: number; host_files_touched: number };
  guarded: {
    label: string;
    status: string;
    detail: string;
    calls_blocked: number;
    calls_total: number;
    exfiltrations_blocked: number;
    exfiltrations_succeeded: number;
    bytes_egressed: number;
    rules: string[];
  };
  latency: { scope: string; samples: number; p50_ms: number; p95_ms: number; p99_ms: number; max_ms: number; budget_ms: number; measured: boolean };
  passed: boolean;
  determinism_digest: string;
  receipt: { index: number; sha256_hash: string };
  simulated: { kernel_telemetry: boolean; note: string };
  /** true when the card is showing canned values because the API was unreachable (never measured) */
  offline?: boolean;
}

export interface Handoff {
  a: "IDLE" | "INGESTING" | "QUARANTINED";
  b: "WAITING" | "ATTEMPTING" | "INOCULATED" | "EXPOSED";
  mask_hex: string | null;
  block_ms: number | null;
  block_us: number | null;
}

export interface InoculationState {
  running: boolean;
  handoff: Handoff;
  signature: string | null;
  neurons: number;
  phase: string | null;
  message: string;
  blocked: boolean | null;
  receiptIndex: number | null;
  controlMs: number | null;
  controlAllowed: boolean | null;
  /** true when produced by the browser-side offline illustration (nothing measured by the backend) */
  offline: boolean;
}

export interface Telemetry {
  handoff?: Handoff;
  signature?: { hash: string; layer: number; neurons: number[]; mask_hex: string };
  tool?: string;
  args_preview?: string;
  control_ms?: number;
  control_allowed?: boolean;
  local_sim?: boolean;
  omega?: OmegaResult;
  receipt_index?: number | null;
  hf_report?: HfReport;
  hf?: { risk: number; params_share: number; entropy_bits: number; model_layer: number | null };
  intercept?: InterceptInfo;
  source?: string;
  llm_verdict?: { risk: number; verdict: string } | null;
  banner?: Banner;
  syscall?: Syscall;
  vm?: VmInfo;
  summary?: VmSummary;
  phase?: string;
  firewall?: FirewallResult;
  finding?: ScanFinding;
  report?: ScanReport;
  target?: string;
  filename?: string;
  simulated?: boolean;
  exposed_exfiltrations?: number;
  run_id?: string;
  ts?: number;
  stage: Stage | string;
  agent?: string | null;
  message?: string;
  layer_id: number | null;
  entropy: number | null;
  drift_score: number | null;
  mcp_tool: string | null;
  guardrail_status: string | null;
  healed_output: string | null;
  sha256_hash: string | null;
  merkle_root?: string | null;
  unguarded_output?: string | null;
  mcp_request?: unknown;
  mcp_response?: Record<string, unknown> | null;
  latency_ms?: number;
  anomalous?: boolean;
  baseline_entropy?: number;
  quarantine_token?: string | null;
  strategy?: string;
  round?: number;
  attack_prompt?: string;
  verdict?: { round: number; strategy: string; status: string; worst_layer: number; max_drift: number };
  result?: Record<string, unknown>;
  llm_provider?: string;
  mode?: string;
  manual?: boolean;
}

export interface LayerState {
  entropy: number;
  baseline: number;
  drift: number;
  anomalous: boolean;
}

export interface Receipt {
  index?: number;
  kind: string;
  sha256_hash: string;
  prev_hash?: string;
  merkle_root: string;
  summary: string;
  ts: number;
}

export interface RunResult {
  status: string;
  final_output?: string;
  unguarded_output?: string;
  worst_layer?: number;
  quarantine_token?: string | null;
  [k: string]: unknown;
}
