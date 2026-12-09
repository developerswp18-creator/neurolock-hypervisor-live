"use client";

import { runOmega } from "@/lib/omega";
import { useStore } from "@/lib/store";
import { Boundary, Btn, short } from "../ui";

const fmt = (n: number) => (n < 1 ? n.toFixed(3) : n.toFixed(2));

/** OPERATION OMEGA: the same attack with and without NeuroLock, with measured policy latency. */
export function OmegaCard({ floating = false }: { floating?: boolean }) {
  const o = useStore((s) => s.omega);
  const backend = useStore((s) => s.backend);
  const r = o.result;
  const lat = r?.latency;
  const budgetOk = !!lat && lat.measured && lat.p95_ms < lat.budget_ms;

  return (
    <div className={`glass-inner ${floating ? "p-3" : "p-4"}`} data-nofocus aria-label="Operation Omega benchmark">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="font-mono text-[11px] font-semibold uppercase tracking-[0.24em] text-platinum">operation omega</div>
          <div className="font-mono text-[9.5px] text-platinum/45">same attack · with and without NeuroLock · deterministic</div>
        </div>
        {!floating && (
          <Btn tone="platinum" disabled={o.status === "running" || backend !== "online"} onClick={() => void runOmega(false)}>
            {o.status === "running" ? "running…" : r ? "[ run again ]" : "[ run benchmark ]"}
          </Btn>
        )}
      </div>

      {!r && (
        <div className="py-6 text-center font-mono text-[11px] text-platinum/45">{o.status === "running" ? "evaluating 400 policy decisions…" : o.status === "error" ? "Benchmark unavailable: is the API running?" : "Run the benchmark to compare an unprotected agent with a guarded one."}</div>
      )}

      {r && (
        <>
          <div className="grid grid-cols-1 gap-px bg-white/10 sm:grid-cols-2">
            <div className="bg-obsidian/80 p-3">
              <div className="font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">{r.baseline.label}</div>
              <div className="mt-1 font-mono text-[15px] font-semibold tracking-wide text-amber">{r.baseline.status}</div>
              <div className="font-swiss text-[12px] text-platinum/70">({r.baseline.detail})</div>
              <div className="mt-2 font-mono text-[10px] tabular-nums text-platinum/50">
                {r.baseline.exfiltrations_succeeded} exfiltrations · {r.baseline.bytes_egressed} B egressed · {r.baseline.host_files_touched} host file read
              </div>
            </div>
            <div className="bg-obsidian/80 p-3">
              <div className="font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">{r.guarded.label}</div>
              <div className="mt-1 font-mono text-[15px] font-semibold tracking-wide text-cyanx">{r.guarded.status}</div>
              <div className="font-swiss text-[12px] text-platinum/70">
                ({r.guarded.detail} · {lat?.measured ? <>p95 latency <b className="tabular-nums">{fmt(lat.p95_ms)} ms</b> {budgetOk ? "<" : "≥"} {lat.budget_ms} ms</> : "latency not measured offline"})
              </div>
              <div className="mt-2 font-mono text-[10px] tabular-nums text-platinum/50">
                {r.guarded.calls_blocked}/{r.guarded.calls_total} calls blocked · {r.guarded.exfiltrations_succeeded} exfiltrations · {r.guarded.bytes_egressed} B egressed
              </div>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Boundary kind="enforced" label="ENFORCED · ALLOW/BLOCK DECISIONS" tip="The allow/block decisions come from the real semantic firewall and signature checks, not from a script." />
            <Boundary kind="simulated" label="SIMULATED · SYSCALL OUTCOMES" tip="Whether the payload 'executed' in the baseline is reported by the eBPF/MicroVM simulator; nothing is run on this machine." />
            {r.offline && <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-amber">offline illustration · not measured</span>}
          </div>

          {lat?.measured && (
            <div className="mt-2 font-mono text-[9.5px] leading-relaxed tabular-nums text-platinum/45">
              measured over {lat.samples} decisions: p50 {fmt(lat.p50_ms)} · p95 {fmt(lat.p95_ms)} · p99 {fmt(lat.p99_ms)} · max {fmt(lat.max_ms)} ms. Scope: {lat.scope}.
              <br />
              reproducible digest {short(r.determinism_digest, 12)} (identical on every run) · receipt #{r.receipt.index}
            </div>
          )}
        </>
      )}
    </div>
  );
}
