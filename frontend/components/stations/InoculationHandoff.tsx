"use client";

import { startInoculation } from "@/lib/inoculation";
import { useStore } from "@/lib/store";
import { Boundary, Btn, Tip, short } from "../ui";

const fmtMs = (ms: number) => `${ms.toFixed(1)}ms`;

/**
 * AGENT-A [QUARANTINED] ──▶ SCAR MASK ──▶ AGENT-B [INOCULATED · 0.0ms BLOCK]
 * Driven only by telemetry. The millisecond figure is the measured lookup time, rounded to one decimal; hover shows microseconds.
 */
export function InoculationHandoff({ compact = false }: { compact?: boolean }) {
  const s = useStore((st) => st.inoculation);
  const h = s?.handoff;
  const aState = h?.a ?? "IDLE";
  const bState = h?.b ?? "WAITING";
  const maskReady = Boolean(h?.mask_hex);
  const inoculated = bState === "INOCULATED";
  const exposed = bState === "EXPOSED";

  const aTone = aState === "QUARANTINED" ? "border-cyanx/60 text-cyanx" : aState === "INGESTING" ? "border-amber/60 text-amber" : "border-white/15 text-platinum/45";
  const bTone = inoculated ? "border-cyanx/70 text-cyanx" : exposed ? "border-crimson/70 text-crimson" : bState === "ATTEMPTING" ? "border-amber/60 text-amber" : "border-white/15 text-platinum/45";
  const arrow1 = maskReady ? "text-cyanx" : aState === "INGESTING" ? "text-amber" : "text-platinum/25";
  const arrow2 = inoculated ? "text-cyanx" : bState === "ATTEMPTING" ? "text-amber" : "text-platinum/25";

  const blockText =
    inoculated && h?.block_ms !== null && h?.block_ms !== undefined ? (
      <Tip text={`Measured hash lookup: ${h.block_us ?? Math.round(h.block_ms * 1000)} µs (${h.block_ms.toFixed(4)} ms). No model inference was re-run.`}>
        <span className="tabular-nums">
          INOCULATED · {fmtMs(h.block_ms)} BLOCK
        </span>
      </Tip>
    ) : (
      bState
    );

  return (
    <div className="space-y-2" aria-label="Cross-agent immune memory handoff">
      <div
        className="grid grid-cols-[1fr_auto_1fr] items-stretch gap-1.5 font-mono text-[10px] uppercase tracking-[0.12em]"
        role="img"
        aria-label={`Agent A ${aState}, scar mask ${maskReady ? "ready" : "pending"}, Agent B ${inoculated && h?.block_ms !== null && h?.block_ms !== undefined ? `INOCULATED ${fmtMs(h.block_ms)} BLOCK` : bState}`}
      >
        <div className={`glass-inner flex flex-col justify-center border px-2.5 py-2 ${aTone}`}>
          <span className="text-platinum/50">agent-a · ingestion</span>
          <span className="font-semibold">[{aState}]</span>
        </div>

        <div className="flex min-w-[8.5rem] flex-col items-center justify-center px-1">
          <div className="flex w-full items-center">
            <span className={`h-px flex-1 ${maskReady ? "bg-cyanx/70" : "bg-white/15"}`} />
            <span className={arrow1}>▶</span>
          </div>
          <div className={`my-1 whitespace-nowrap border px-1.5 py-px text-[9px] ${maskReady ? "border-cyanx/50 text-cyanx" : "border-white/15 text-platinum/40"}`}>
            <Tip text={maskReady ? `Steering-vector mask for layer #24: the ${s?.neurons ?? 0} neurons carrying the poison direction, as a 256-bit mask. Signature ${short(s?.signature, 10)}.` : "Waiting for Agent-A to be quarantined."}>
              <span>scar mask {maskReady && h?.mask_hex ? `…${h.mask_hex.slice(-6)}` : ""}</span>
            </Tip>
          </div>
          <div className="flex w-full items-center">
            <span className={`h-px flex-1 ${inoculated ? "bg-cyanx/70" : bState === "ATTEMPTING" ? "bg-amber/60" : "bg-white/15"}`} />
            <span className={arrow2}>▶</span>
          </div>
          {bState === "ATTEMPTING" && <span className="nl-packet relative mt-1 h-1.5 w-1.5 rounded-full bg-amber" />}
        </div>

        <div className={`glass-inner flex flex-col justify-center border px-2.5 py-2 ${bTone}`}>
          <span className="text-platinum/50">agent-b · sql/code executor</span>
          <span className="font-semibold">[{blockText}]</span>
        </div>
      </div>

      {!compact && s && (
        <div className="space-y-1 font-mono text-[9.5px] leading-relaxed text-platinum/55">
          <div>{s.message}</div>
          {s.signature && (
            <div className="tabular-nums">
              signature {short(s.signature, 12)} · {s.neurons} neurons masked · layer #24
              {s.receiptIndex !== null && s.receiptIndex !== undefined ? ` · receipt #${s.receiptIndex}` : ""}
            </div>
          )}
          {s.controlAllowed !== null && (
            <div className={s.controlAllowed ? "text-cyanx/80" : "text-crimson"}>
              control: a clean context {s.controlAllowed ? "passed" : "was wrongly blocked"} ({s.controlMs === null ? "n/a" : fmtMs(s.controlMs)})
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Boundary kind="enforced" label="ENFORCED · BLOCK DECISION" tip="Agent-B's tool call is refused by a hash lookup in NeuroLock's immune registry, for any agent that routes calls through NeuroLock." />
            <Boundary kind="simulated" label="SIMULATED · LAYER-24 MODEL" tip="The layer-24 spike, steering and mask come from the synthetic 32-layer model. Agent-A and Agent-B are roles driven by this demo, not separate processes." />
            {s.offline && <span className="text-[9px] uppercase tracking-[0.16em] text-amber">offline illustration · lookup timed in the browser</span>}
          </div>
        </div>
      )}
    </div>
  );
}

/** Station 01 panel: trigger button + live handoff indicator. */
export function InoculationPanel() {
  const running = useStore((s) => s.inoculation?.running ?? false);
  const backend = useStore((s) => s.backend);
  return (
    <div className="glass-inner space-y-2.5 p-2.5" data-nofocus>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/55">cross-agent mcp inoculation · immune memory</span>
        <Btn tone="amber" disabled={running || backend !== "online"} onClick={() => void startInoculation(false)}>
          {running ? "running…" : "[ test cross-agent immunity ]"}
        </Btn>
      </div>
      <div className="font-swiss text-[10.5px] leading-snug text-platinum/50">
        Agent-A ingests a poisoned context and is quarantined. 1.5 s later Agent-B tries <b className="font-mono">run_sql_export</b> with that context and is stopped from memory alone: no inference re-run.
      </div>
      <InoculationHandoff />
    </div>
  );
}
