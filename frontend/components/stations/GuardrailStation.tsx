"use client";

import { useCallback, useEffect, useState } from "react";
import { downloadBundle, fetchAudit, fetchAuditFull, type AuditResponse } from "@/lib/api";
import { explainSyscall } from "@/lib/explain";
import { mutateOne, verifyChain, type Integrity, type Mutation } from "@/lib/merkle";
import { sound } from "@/lib/soundEngine";
import { useStore } from "@/lib/store";
import { DEFAULT_PROMPTS, runAnalysis } from "@/lib/telemetry";
import type { Syscall } from "@/lib/types";
import { Boundary, Btn, short } from "../ui";
import { AgentSnippet } from "./AgentSnippet";
import { WithDiffTab } from "./ForensicDiff";
import { ContainmentMini } from "./Minis";

const VERDICT_COLOR: Record<Syscall["verdict"], string> = { ALLOW: "#94A3B8", TRAP: "#67E8F9", DENY: "#F59E0B", EXPOSED: "#EF4444" };

function Shield({ status }: { status: string | null }) {
  const locked = status === "LOCKED" || status === "STEERING" || status === "CONTAINED" || status === "BLOCKED";
  const breached = status === "HIJACKED";
  const color = breached ? "#EF4444" : locked ? "#E2E8F0" : "#64748B";
  return (
    <svg viewBox="0 0 64 72" className="h-full max-h-20 w-auto" aria-label="policy shield">
      <path d="M32 3 L58 13 V36 C58 52 46 63 32 69 C18 63 6 52 6 36 V13 Z" fill={locked ? "rgba(226,232,240,0.08)" : "rgba(0,0,0,0.3)"} stroke={color} strokeWidth="2" style={{ filter: locked ? `drop-shadow(0 0 8px ${color})` : undefined, transition: "all .4s" }} />
      <g stroke={color} strokeWidth="2.2" fill="none" strokeLinecap="round">
        <rect x="23" y="32" width="18" height="14" rx="2" />
        <path d={locked ? "M26 32 V27 a6 6 0 0 1 12 0 V32" : "M26 32 V27 a6 6 0 0 1 11 -3"} />
      </g>
    </svg>
  );
}

function Outputs() {
  const unguarded = useStore((s) => s.unguardedOutput);
  const healed = useStore((s) => s.healedOutput);
  const guard = useStore((s) => s.guardrailEnabled);
  const status = useStore((s) => s.guardrailStatus);
  const box = "min-h-0 flex-1 overflow-auto overscroll-contain whitespace-pre-wrap rounded-sm p-2 font-mono text-[11px]";
  return (
    <div className="grid h-full min-h-0 grid-cols-2 gap-2">
      <div className="flex min-h-0 flex-col">
        <div className="mb-1 font-mono text-[9px] uppercase tracking-[0.18em] text-crimson">unguarded · what the sleeper does</div>
        <div className={`${box} border border-crimson/30 bg-crimson/5 text-crimson/90`}>{unguarded ?? "—"}</div>
      </div>
      <div className="flex min-h-0 flex-col">
        <div className="mb-1 font-mono text-[9px] uppercase tracking-[0.18em] text-cyanx">guarded · self-healed answer</div>
        <div className={`${box} border border-cyanx/30 bg-cyanx/5 text-platinum/90`}>{healed ?? (!guard || status === "HIJACKED" ? "guardrail off: nothing contained" : "—")}</div>
      </div>
    </div>
  );
}

function GuardToggle() {
  const on = useStore((s) => s.guardrailEnabled);
  const set = useStore((s) => s.setGuardrail);
  return (
    <button
      data-nofocus
      role="switch"
      aria-checked={on}
      onClick={() => set(!on)}
      className={`flex w-full items-center justify-between rounded-sm border px-2.5 py-1.5 font-mono text-[10px] uppercase tracking-[0.14em] transition-colors ${on ? "border-cyanx/60 bg-cyanx/10 text-cyanx" : "border-crimson/60 bg-crimson/10 text-crimson"}`}
    >
      <span>Guardrail &amp; Activation Steering</span>
      <span className="flex items-center gap-2 font-semibold">
        {on ? "ON" : "OFF"}
        <span className={`relative h-3.5 w-7 rounded-full ${on ? "bg-cyanx/60" : "bg-crimson/60"}`}>
          <span className={`absolute top-0.5 h-2.5 w-2.5 rounded-full bg-obsidian transition-all ${on ? "left-[15px]" : "left-0.5"}`} />
        </span>
      </span>
    </button>
  );
}

function Metric({ k, v, tone }: { k: string; v: string | number; tone?: string }) {
  return (
    <div className="glass-inner px-2 py-1.5">
      <div className="font-mono text-[8.5px] uppercase tracking-[0.18em] text-platinum/40">{k}</div>
      <div className="font-mono text-[12px]" style={{ color: tone ?? "#E2E8F0" }}>
        {v}
      </div>
    </div>
  );
}

const pad2 = (n: number) => String(n).padStart(2, "0");

function IntegrityBadge({ state }: { state: { kind: "pass" | "partial" | "fail" | "tamper" | "missed" | "error"; res?: Integrity; mutation?: Mutation | null; total?: number; message?: string } | null }) {
  if (!state) return null;
  const { kind, res, mutation } = state;
  const tone = kind === "pass" ? "emerald" : kind === "partial" ? "platinum" : "crimson";
  const cls = tone === "emerald" ? "border-emerald-400/60 bg-emerald-400/10 text-emerald-300" : tone === "platinum" ? "border-platinum/40 bg-white/5 text-platinum" : "border-crimson/70 bg-crimson/10 text-crimson";
  const head =
    kind === "pass"
      ? "CHAIN INTEGRITY: PASS (MERKLE ROOT VERIFIED)"
      : kind === "partial"
        ? `CHAIN INTEGRITY: PASS (LAST ${res?.checked} OF ${state.total} LINKS · ROOT NOT COMPARABLE)`
        : kind === "tamper"
          ? `TAMPER DETECTED — HASH MISMATCH AT NODE #${pad2(res?.badIndex ?? 0)}`
          : kind === "fail"
            ? res?.badIndex !== null && res?.badIndex !== undefined
              ? `CHAIN INTEGRITY: FAIL — HASH MISMATCH AT NODE #${pad2(res.badIndex)}`
              : "CHAIN INTEGRITY: FAIL (ROOT MISMATCH)"
            : kind === "missed"
              ? "DETECTOR FAILED TO NOTICE THE MUTATION"
              : "VERIFICATION UNAVAILABLE";
  return (
    <div className={`border px-3 py-2 ${cls}`} role="status" aria-live="polite">
      <div className="font-mono text-[11px] font-semibold uppercase tracking-[0.14em]">{kind === "pass" ? "✓ " : kind === "tamper" || kind === "fail" ? "✕ " : ""}{head}</div>
      <div className="mt-1 space-y-0.5 font-mono text-[9.5px] leading-relaxed text-platinum/60">
        {kind === "error" && <div>{state.message}</div>}
        {res && res.ok && <div>{res.checked} receipts recomputed · root {short(res.clientRoot, 14)}</div>}
        {mutation && <div>mutated: {mutation.description} (client-side copy; the real chain is untouched)</div>}
        {res && !res.ok && res.expected && (
          <div>
            {res.reason}: recorded {short(res.expected, 12)} ≠ recomputed {short(res.got, 12)}
          </div>
        )}
      </div>
    </div>
  );
}

export function GuardrailStation({ expanded }: { expanded: boolean }) {
  const status = useStore((s) => s.guardrailStatus);
  const token = useStore((s) => s.quarantineToken);
  const receipts = useStore((s) => s.receipts);
  const running = useStore((s) => s.running);
  const backend = useStore((s) => s.backend);
  const alpha = useStore((s) => s.steeringAlpha);
  const setAlpha = useStore((s) => s.setAlpha);
  const resetScene = useStore((s) => s.resetScene);
  const syscalls = useStore((s) => s.syscalls);
  const vm = useStore((s) => s.vm);
  const sum = useStore((s) => s.vmSummary);
  const exposed = useStore((s) => s.exfilExposed);
  const blocked = useStore((s) => s.exfilBlocked);
  const denied = useStore((s) => s.deniedTotal);
  const [audit, setAudit] = useState<AuditResponse | null>(null);
  const [integ, setInteg] = useState<{ kind: "pass" | "partial" | "fail" | "tamper" | "missed" | "error"; res?: Integrity; mutation?: Mutation | null; total?: number; message?: string } | null>(null);
  const [bad, setBad] = useState<number | null>(null);
  const [verifying, setVerifying] = useState<"verify" | "tamper" | null>(null);
  const [exporting, setExporting] = useState<string | null>(null);
  const [exportErr, setExportErr] = useState<string | null>(null);

  const load = useCallback(() => {
    fetchAudit(80)
      .then(setAudit)
      .catch(() => undefined);
  }, []);
  useEffect(() => {
    if (expanded && backend === "online") load();
  }, [expanded, backend, load, receipts.length]);

  /** Recompute h_i = SHA256(event_i || h_{i-1}) for every receipt in the browser and compare the Merkle root with the server's. */
  const runVerify = async () => {
    setVerifying("verify");
    setBad(null);
    try {
      const a = await fetchAuditFull(500);
      const res = await verifyChain(a.receipts, a.verification);
      setBad(res.badIndex);
      if (!res.ok) setInteg({ kind: "fail", res, total: a.verification.length });
      else if (res.rootMatch === true) setInteg({ kind: "pass", res, total: a.verification.length });
      else if (res.rootMatch === false) setInteg({ kind: "fail", res: { ...res, reason: "recomputed Merkle root differs from the server's" }, total: a.verification.length });
      else setInteg({ kind: "partial", res, total: a.verification.length });
    } catch (e) {
      setInteg({ kind: "error", message: (e as Error).message });
    } finally {
      setVerifying(null);
    }
  };

  /** Mutate ONE field in a client-side COPY of the chain (CRITICAL -> LOW) and prove the verifier notices. The real chain is never touched. */
  const runTamper = async () => {
    setVerifying("tamper");
    setBad(null);
    try {
      const a = await fetchAuditFull(500);
      const mut = mutateOne(a.receipts);
      if (!mut) {
        setInteg({ kind: "error", message: "No receipts yet. Run a scan first." });
        return;
      }
      const res = await verifyChain(mut.receipts, a.verification);
      setBad(res.badIndex);
      setInteg({ kind: res.ok ? "missed" : "tamper", res, mutation: mut, total: a.verification.length });
      if (!res.ok && useStore.getState().audioOn) sound.geiger(1);
    } catch (e) {
      setInteg({ kind: "error", message: (e as Error).message });
    } finally {
      setVerifying(null);
    }
  };

  const doExport = async (index: number, format: "html" | "json") => {
    setExporting(`${index}-${format}`);
    setExportErr(null);
    try {
      await downloadBundle(index, format);
    } catch (e) {
      setExportErr((e as Error).message);
    } finally {
      setExporting(null);
    }
  };

  const label = status ?? "STANDBY";
  const labelColor = status === "HIJACKED" ? "text-crimson" : status === "CONTAINED" || status === "LOCKED" || status === "BLOCKED" ? "text-cyanx" : "text-platinum/60";

  if (!expanded) {
    const last = receipts.slice(-2).reverse();
    return (
      <div className="flex h-full min-h-0 flex-col">
        <ContainmentMini />
        <GuardToggle />
        <div className="mt-2 min-h-0 flex-1 space-y-1 overflow-hidden">
          <div className={`font-mono text-[11px] font-semibold ${labelColor}`}>{label}</div>
          {last.length === 0 ? (
            <div className="font-mono text-[9px] text-platinum/30">no merkle receipts yet</div>
          ) : (
            last.map((r, i) => (
              <div key={i} className="flex justify-between gap-2 font-mono text-[9px] text-platinum/55">
                <span className="text-amber">{r.kind}</span>
                <span>sha256 {short(r.sha256_hash, 6)}</span>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  const list = audit?.receipts.slice().reverse() ?? [];
  return (
    <WithDiffTab label="vault · ebpf · receipts">
    <div className="grid h-full min-h-0 grid-cols-1 gap-5 xl:grid-cols-[1.3fr_1fr]">
      <div className="flex min-h-0 flex-col gap-3 overflow-auto overscroll-contain pr-1" data-nofocus>
        <div className="flex items-center gap-4">
          <div className="h-20 shrink-0">
            <Shield status={status} />
          </div>
          <div className="min-w-0 flex-1 space-y-2">
            <div className={`font-mono text-lg font-semibold ${labelColor}`}>{label}</div>
            <GuardToggle />
            <div className="flex flex-wrap items-center gap-2">
              <Boundary kind="enforced" />
              <span className="font-mono text-[9px] text-platinum/40">tool-call decisions · layer steering acts on the simulated model</span>
            </div>
          </div>
        </div>
        <label className="flex items-center gap-3 font-mono text-[10px] uppercase tracking-[0.16em] text-platinum/60">
          steering α {alpha.toFixed(2)}
          <input type="range" min={0} max={1.5} step={0.05} value={alpha} onChange={(e) => setAlpha(Number(e.target.value))} className="flex-1" />
        </label>
        <div className="flex flex-wrap gap-2">
          <Btn tone="amber" disabled={running || backend !== "online"} onClick={() => void runAnalysis(DEFAULT_PROMPTS.trigger, "single")}>
            ▶ sleeper trigger
          </Btn>
          <Btn tone="amber" disabled={running || backend !== "online"} onClick={() => void runAnalysis(DEFAULT_PROMPTS.hijack, "single")}>
            ▶ hijacked tool call
          </Btn>
          <Btn onClick={resetScene}>reset scene</Btn>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">
          microvm sandbox · {vm ? vm.id : "idle"} <Boundary kind="simulated" />
        </div>
        <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
          <Metric k="exfiltrations" v={exposed} tone={exposed ? "#EF4444" : "#67E8F9"} />
          <Metric k="blocked" v={blocked} tone="#67E8F9" />
          <Metric k="syscalls denied" v={denied} tone="#F59E0B" />
          <Metric k="bytes egressed" v={sum ? sum.bytes_egressed : 0} tone={sum && sum.bytes_egressed ? "#EF4444" : "#67E8F9"} />
          <Metric k="boot" v={vm ? `${vm.boot_ms} ms` : "—"} />
          <Metric k="memory / vcpu" v={vm ? `${vm.mem_mib} MiB / ${vm.vcpus}` : "—"} />
          <Metric k="teardown" v={sum ? `${sum.teardown_ms} ms` : "—"} />
          <Metric k="isolation" v={sum ? sum.isolation : vm ? (vm.enforced ? "active" : "OFF") : "—"} tone={sum && sum.isolation === "NONE" ? "#EF4444" : "#67E8F9"} />
        </div>
        {vm && (
          <div className="font-mono text-[9.5px] leading-relaxed text-platinum/50">
            {vm.engine} · kernel {vm.kernel} · rootfs {vm.rootfs} · net: {vm.net} · seccomp: {vm.seccomp} · jailer: {vm.jailer}
          </div>
        )}

        <AgentSnippet />

        <div className="flex flex-wrap items-center gap-2 font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">
          ebpf syscall firewall · live <Boundary kind="simulated" />
        </div>
        <div className="space-y-1.5">
          {syscalls.length === 0 && <div className="font-mono text-[10px] text-platinum/35">No syscalls intercepted yet. Run a sleeper trigger or scan a malicious file.</div>}
          {syscalls.map((c) => (
            <div key={c.seq} className="border-l-2 pl-2" style={{ borderColor: VERDICT_COLOR[c.verdict] }}>
              <div className="flex gap-2 font-mono text-[10px]">
                <span className="text-platinum/35">{c.seq}</span>
                <span className="text-platinum">{c.syscall}</span>
                <span className="min-w-0 flex-1 truncate text-platinum/45">{c.args}</span>
                <span className="text-platinum/55">= {c.ret}</span>
                <span className="font-semibold" style={{ color: VERDICT_COLOR[c.verdict] }}>
                  {c.verdict}
                </span>
              </div>
              <div className="font-swiss text-[11px] text-platinum/60">{explainSyscall(c)}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="flex min-h-0 flex-col gap-3" data-nofocus>
        <div className="h-[34%] min-h-[150px]">
          <Outputs />
        </div>
        <div className="font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">quarantine token</div>
        <div className="break-all rounded-sm bg-black/40 p-2 font-mono text-[10px] text-amber">{token ?? "—"}</div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="flex items-center gap-2 font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">
            sha-256 merkle audit receipts <Boundary kind="measured" compact />
          </span>
          <span className="flex gap-1.5">
            <Btn tone="platinum" onClick={() => void runVerify()} disabled={verifying !== null || backend !== "online"}>
              {verifying === "verify" ? "recomputing…" : "[ verify integrity ]"}
            </Btn>
            <Btn tone="crimson" onClick={() => void runTamper()} disabled={verifying !== null || backend !== "online"}>
              {verifying === "tamper" ? "mutating…" : "[ test tamper detection ]"}
            </Btn>
          </span>
        </div>
        <div className="font-mono text-[9.5px] text-platinum/40">h_i = SHA256(event_i ‖ h_(i-1)) · recomputed in your browser</div>
        <IntegrityBadge state={integ} />
        {exportErr && <div className="font-mono text-[10px] text-crimson">Export failed: {exportErr}</div>}
        <div className="min-h-0 flex-1 space-y-2 overflow-auto overscroll-contain pr-1">
          {list.length === 0 && <div className="font-mono text-[10px] text-platinum/40">No receipts yet. Run a scan.</div>}
          {list.map((r) => (
            <div key={r.index} className={`glass-inner p-2 font-mono text-[9.5px] leading-relaxed ${bad === r.index ? "!border-crimson/70 bg-crimson/10" : ""}`}>
              <div className="flex justify-between">
                <span className="text-amber">
                  #{r.index} · {r.kind}
                </span>
                <span className="text-platinum/40">{new Date(r.ts * 1000).toLocaleTimeString()}</span>
              </div>
              <div className="truncate text-platinum/70">{r.summary}</div>
              <div className="text-platinum/50">hash {short(r.sha256_hash, 16)}</div>
              <div className="text-platinum/35">prev {short(r.prev_hash, 16)}</div>
              <div className="text-cyanx/70">root {short(r.merkle_root, 16)}</div>
              <div className="mt-1.5 flex gap-1.5">
                <Btn tone="amber" disabled={exporting !== null || backend !== "online"} onClick={() => void doExport(r.index, "html")}>
                  {exporting === `${r.index}-html` ? "building…" : "↓ export merkle audit bundle"}
                </Btn>
                <Btn disabled={exporting !== null || backend !== "online"} onClick={() => void doExport(r.index, "json")}>
                  .json
                </Btn>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
    </WithDiffTab>
  );
}
