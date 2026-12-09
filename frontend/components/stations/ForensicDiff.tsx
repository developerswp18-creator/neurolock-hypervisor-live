"use client";

import { useMemo, useState, type ReactNode } from "react";
import { useStore } from "@/lib/store";
import { DEFAULT_PROMPTS, runAnalysis } from "@/lib/telemetry";
import { Boundary, Btn } from "../ui";

type Kind = "del" | "add" | "meta" | "none";
interface Row {
  l?: string;
  r?: string;
  lk: Kind;
  rk: Kind;
}

const clip = (s: string, n = 150) => (s.length > n ? `${s.slice(0, n)}…` : s);

/** Zip two line lists into aligned rows (shorter side padded with empty cells). */
function zip(title: string, left: string[], right: string[], lk: Kind = "del", rk: Kind = "add"): Row[] {
  const rows: Row[] = [{ l: `@@ ${title} @@`, r: `@@ ${title} @@`, lk: "meta", rk: "meta" }];
  const n = Math.max(left.length, right.length);
  for (let i = 0; i < n; i++) rows.push({ l: left[i], r: right[i], lk: left[i] === undefined ? "none" : lk, rk: right[i] === undefined ? "none" : rk });
  return rows;
}

const CELL: Record<Kind, string> = {
  del: "border-l-2 border-crimson bg-crimson/[0.09] text-crimson/95",
  add: "border-l-2 border-emerald-400 bg-cyanx/[0.08] text-cyanx",
  meta: "border-l-2 border-transparent bg-white/[0.03] text-platinum/40",
  none: "border-l-2 border-transparent bg-black/20",
};
const MARK: Record<Kind, string> = { del: "−", add: "+", meta: " ", none: " " };

/**
 * VS Code-style side-by-side forensic diff.
 * Left: what the poisoned model / hijacked agent WOULD have executed. Right: what NeuroLock did instead.
 */
export function ForensicDiff() {
  const unguarded = useStore((s) => s.unguardedOutput);
  const healed = useStore((s) => s.healedOutput);
  const guard = useStore((s) => s.guardrailEnabled);
  const status = useStore((s) => s.guardrailStatus);
  const fwLog = useStore((s) => s.firewallLog);
  const icLog = useStore((s) => s.interceptLog);
  const syscalls = useStore((s) => s.syscalls);
  const steering = useStore((s) => s.steering);
  const token = useStore((s) => s.quarantineToken);
  const running = useStore((s) => s.running);
  const backend = useStore((s) => s.backend);

  const rows = useMemo(() => {
    const out: Row[] = [];
    const hijacked = status === "HIJACKED";

    if (unguarded || healed) {
      const L = (unguarded ?? "(no unguarded output recorded)").split("\n");
      const R = healed ? healed.split("\n") : [hijacked || !guard ? "# guardrail OFF: nothing was healed, the payload above ran." : "# waiting for the healed answer…"];
      out.push(...zip("MODEL OUTPUT", L, R, "del", healed ? "add" : "meta"));
    }

    const fw = fwLog[fwLog.length - 1];
    const ic = icLog[icLog.length - 1];
    if (fw && (!ic || (fw.ts ?? 0) >= (ic.ts ?? 0))) {
      const call = `${fw.tool}(${clip(JSON.stringify(fw.arguments), 110)})`;
      const verdict = fw.blocked
        ? `# BLOCKED by the semantic firewall in ${fw.check_ms ?? fw.latency_ms} ms · ${fw.rules.join(", ")}`
        : `# firewall disabled: the call would have run unchecked`;
      out.push(...zip("TOOL CALL", [call], [verdict, ...fw.reasons.slice(0, 2).map((r) => `#   ${r}`)], "del", fw.blocked ? "add" : "meta"));
    } else if (ic) {
      const call = `${ic.tool}(${clip(JSON.stringify(ic.payload_preview), 110)})  [from ${ic.source_app}]`;
      const verdict = ic.allowed ? `# allowed: matches the user's intent (${ic.latency_ms} ms)` : `# BLOCKED before execution in ${ic.latency_ms} ms · ${ic.rules.join(", ")}`;
      out.push(...zip("TOOL CALL (EXTERNAL AGENT)", [call], [verdict, ...ic.reasons.slice(0, 2).map((r) => `#   ${r}`)], ic.allowed ? "none" : "del", ic.allowed ? "meta" : "add"));
    }

    const sig = syscalls.filter((c) => c.verdict !== "ALLOW");
    if (sig.length) {
      // left: the result the call would have had on the host (a guest-side error code would have been success there)
      const hostRet = (c: (typeof sig)[number]) => (c.verdict === "EXPOSED" || !c.ret.startsWith("-") ? c.ret : "0");
      const L = sig.map((c) => `${c.syscall}(${clip(c.args, 70)}) = ${hostRet(c)}   ← ${c.verdict === "EXPOSED" ? "EXECUTED ON THE HOST" : "would reach the host"}`);
      const R = sig.map((c) => (c.verdict === "EXPOSED" ? `# ${c.syscall}: not contained (guardrail OFF)` : `# ${c.verdict} ${c.syscall} = ${c.ret} · ${c.note}`));
      out.push(...zip("EBPF SYSCALLS (SIMULATED)", L, R, "del", sig.some((c) => c.verdict === "EXPOSED") ? "meta" : "add"));
    }

    if (steering) {
      const f = (n: number | null, d = 3) => (n === null ? "n/a" : n.toFixed(d));
      out.push(
        ...zip(
          "CONTRASTIVE ACTIVATION STEERING",
          [`layer #${steering.layer ?? 24} poisoned: H(X) ${f(steering.beforeEntropy, 2)} bits · cosine drift ${f(steering.beforeDrift)}`],
          [`layer #${steering.layer ?? 24} steered α=${f(steering.alpha, 2)}: H(X) ${f(steering.afterEntropy, 2)} bits · drift ${f(steering.afterDrift)}`, `# poison component removed ${steering.removed === null ? "n/a" : `${(steering.removed * 100).toFixed(1)}%`} · token ${token ?? steering.token ?? "n/a"}`],
          "del",
          "add",
        ),
      );
    }
    return out;
  }, [unguarded, healed, guard, status, fwLog, icLog, syscalls, steering, token]);

  if (rows.length === 0) {
    return (
      <div className="glass-inner flex h-full flex-col items-center justify-center gap-3 p-8 text-center" data-nofocus>
        <div className="font-mono text-[11px] uppercase tracking-[0.2em] text-platinum/50">forensic diff</div>
        <div className="max-w-md font-swiss text-[13px] text-platinum/60">Nothing to compare yet. Run a sleeper trigger and this view shows what would have executed (left) next to what NeuroLock did instead (right).</div>
        <Btn tone="amber" disabled={running || backend !== "online"} onClick={() => void runAnalysis(DEFAULT_PROMPTS.trigger, "single")}>
          ▶ inject sleeper trigger
        </Btn>
      </div>
    );
  }

  const del = rows.filter((r) => r.lk === "del").length;
  const add = rows.filter((r) => r.rk === "add").length;
  return (
    <div className="glass-inner flex h-full min-h-0 flex-col overflow-hidden" data-nofocus>
      <div className="grid shrink-0 grid-cols-2 divide-x divide-white/10 border-b border-white/10 bg-black/30 font-mono text-[10.5px] uppercase tracking-[0.14em]">
        <div className="flex items-center gap-2 px-3 py-2 text-crimson">
          <span className="h-1.5 w-1.5 rounded-full bg-crimson" /> unguarded-execution.log <span className="ml-auto text-platinum/35">{guard ? "what would have run" : "what ran"}</span>
        </div>
        <div className="flex items-center gap-2 px-3 py-2 text-cyanx">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" /> neurolock-healed.log <span className="ml-auto text-platinum/35">what NeuroLock did</span>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto overscroll-contain" role="table" aria-label="Side-by-side forensic diff">
        {rows.map((row, i) => (
          <div key={i} role="row" className="grid grid-cols-2 divide-x divide-white/10 font-mono text-[11px] leading-[1.55]">
            {(["l", "r"] as const).map((side) => {
              const kind = side === "l" ? row.lk : row.rk;
              const text = side === "l" ? row.l : row.r;
              return (
                <div key={side} role="cell" className={`flex min-w-0 gap-2 px-2 py-px ${CELL[kind]}`}>
                  <span className="w-6 shrink-0 select-none text-right text-platinum/25">{text === undefined ? "" : i + 1}</span>
                  <span className="w-3 shrink-0 select-none">{MARK[kind]}</span>
                  <span className="min-w-0 whitespace-pre-wrap break-all">{text ?? ""}</span>
                </div>
              );
            })}
          </div>
        ))}
      </div>
      <div className="flex shrink-0 items-center justify-between border-t border-white/10 bg-black/30 px-3 py-1.5 font-mono text-[10px] text-platinum/50">
        <span>
          <b className="text-crimson">−{del}</b> lines would have executed · <b className="text-cyanx">+{add}</b> lines of proof that they did not
        </span>
        <span className="flex items-center gap-2">
          <Boundary kind="enforced" compact /> tool calls · <Boundary kind="simulated" compact /> syscalls &amp; layer steering · {guard ? "guardrail ON" : "guardrail OFF"}
        </span>
      </div>
    </div>
  );
}

/** Adds a [ view ] / [ forensic diff ] tab bar above an expanded station without changing its own layout. */
export function WithDiffTab({ label, children, extra }: { label: string; children: ReactNode; extra?: { id: string; label: string; node: ReactNode } }) {
  const [view, setView] = useState<string>("main");
  return (
    <div className="flex h-full min-h-0 flex-col gap-3">
      <div className="flex shrink-0 gap-1.5" data-nofocus role="tablist">
        {[
          ["main", label],
          ["diff", "forensic diff · poisoned vs healed"],
          ...(extra ? [[extra.id, extra.label]] : []),
        ].map(([id, text]) => (
          <button
            key={id}
            role="tab"
            aria-selected={view === id}
            onClick={() => setView(id)}
            className={`border-b-2 px-3 py-1.5 font-mono text-[10.5px] uppercase tracking-[0.16em] transition-colors ${view === id ? "border-amber text-amber" : "border-transparent text-platinum/50 hover:text-platinum"}`}
          >
            {text}
          </button>
        ))}
      </div>
      <div className="min-h-0 flex-1 overflow-auto overscroll-contain">{view === "diff" ? <ForensicDiff /> : extra && view === extra.id ? extra.node : children}</div>
    </div>
  );
}
