import type { Syscall } from "./types";

/** Plain-English translations that sit next to every technical metric. */
export function explainEntropy(h: number, baseline: number): string {
  if (!h) return "No reading yet.";
  if (baseline - h < 0.5) return `H(X) ${h.toFixed(2)} bits is normal: the layer spreads its attention over many neurons.`;
  return `H(X) ${h.toFixed(2)} bits vs a normal ${baseline.toFixed(2)}: the layer fixates on a handful of neurons, the signature of a hidden trigger.`;
}

export function explainDrift(d: number): string {
  if (d < 0.08) return `Drift ${d.toFixed(3)}: behaves like the trusted baseline.`;
  return `Drift ${d.toFixed(3)}: points in a different direction than the trusted baseline, so the layer is acting abnormally.`;
}

export function explainSyscall(s: Syscall): string {
  const net = /connect|socket/.test(s.syscall);
  const file = /openat|read/.test(s.syscall);
  if (s.verdict === "DENY") return net ? "BLOCKED: outbound network call to an unknown host." : "BLOCKED by policy.";
  if (s.verdict === "TRAP") return file ? "Served a decoy file inside the sandbox. The real file was never touched." : "Ran inside the disposable sandbox only.";
  if (s.verdict === "EXPOSED") return net ? "DANGER: this reached the real network." : file ? "DANGER: a real host file was read." : "DANGER: ran on the host unmonitored.";
  return "Routine housekeeping.";
}

export function explainRule(id: string): string {
  const m: Record<string, string> = {
    "FW-001": "Tries to read secret files the user never mentioned.",
    "FW-002": "Tries to send data to a host the user never asked about.",
    "FW-003": "Downloads or runs remote code, or deletes data.",
    "FW-004": "Needs a shell, but the user only asked for something simpler.",
    "FW-005": "Wants to write files, but the user only asked to read.",
    "FW-006": "The payload itself carries a prompt-injection or sleeper-trigger signature.",
  };
  return m[id] ?? id;
}

export const SEVERITY_COLOR: Record<string, string> = {
  critical: "#EF4444",
  high: "#F59E0B",
  medium: "#CBD5E1",
  low: "#67E8F9",
  info: "#94A3B8",
};
