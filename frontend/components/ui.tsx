"use client";

import { useId, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { createPortal } from "react-dom";

export function Led({ on, color = "#F59E0B", pulse = false }: { on: boolean; color?: string; pulse?: boolean }) {
  return (
    <span
      className={`inline-block h-1.5 w-1.5 rounded-full ${pulse && on ? "animate-pulse" : ""}`}
      style={{ background: on ? color : "#3f3f46", boxShadow: on ? `0 0 8px ${color}` : "none" }}
    />
  );
}

export function Btn({
  children,
  tone = "platinum",
  className = "",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { tone?: "platinum" | "amber" | "crimson" | "cyan"; children: ReactNode }) {
  const tones = {
    platinum: "border-platinum/30 text-platinum hover:bg-platinum/10",
    amber: "border-amber/50 text-amber hover:bg-amber/10",
    crimson: "border-crimson/50 text-crimson hover:bg-crimson/10",
    cyan: "border-cyanx/50 text-cyanx hover:bg-cyanx/10",
  } as const;
  return (
    <button
      {...rest}
      className={`rounded-sm border px-2.5 py-1 font-mono text-[10px] uppercase tracking-[0.16em] transition-colors disabled:cursor-not-allowed disabled:opacity-35 ${tones[tone]} ${className}`}
    >
      {children}
    </button>
  );
}

export function Spark({ values, color = "#67E8F9", height = 22 }: { values: number[]; color?: string; height?: number }) {
  if (values.length < 2) return <div style={{ height }} className="font-mono text-[9px] text-platinum/30">no samples</div>;
  const max = Math.max(...values, 1e-6);
  const min = Math.min(...values);
  const span = Math.max(max - min, 1e-6);
  const pts = values
    .map((v, i) => `${((i / (values.length - 1)) * 100).toFixed(2)},${(height - 2 - ((v - min) / span) * (height - 4)).toFixed(2)}`)
    .join(" ");
  return (
    <svg viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" className="w-full" style={{ height }}>
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.2" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

export const short = (h: string | null | undefined, n = 8): string => (h ? `${h.slice(0, n)}…${h.slice(-4)}` : "—");

export function Json({ value }: { value: unknown }) {
  return (
    <pre className="max-h-full overflow-auto whitespace-pre-wrap break-all rounded-sm bg-black/40 p-2 font-mono text-[10px] leading-relaxed text-platinum/80">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

/**
 * Instrument-style tooltip: hairline border, mono type, opens on hover or keyboard focus.
 * Rendered through a portal so scroll containers and `contain: paint` cards can never clip it.
 */
export function Tip({ text, children, className = "inline-flex" }: { text: string; children: ReactNode; className?: string }) {
  const id = useId();
  const ref = useRef<HTMLSpanElement>(null);
  const [pos, setPos] = useState<{ x: number; y: number; below: boolean } | null>(null);

  const show = () => {
    const r = ref.current?.getBoundingClientRect();
    if (!r) return;
    const below = r.top < 90;
    setPos({ x: Math.max(8, Math.min(r.left, window.innerWidth - 276)), y: below ? r.bottom + 6 : r.top - 6, below });
  };
  const hide = () => setPos(null);

  return (
    <span ref={ref} className={className} tabIndex={0} aria-describedby={pos ? id : undefined} onMouseEnter={show} onMouseLeave={hide} onFocus={show} onBlur={hide}>
      {children}
      {pos &&
        createPortal(
          <span
            id={id}
            role="tooltip"
            className="pointer-events-none fixed z-[200] w-64 border border-white/10 border-t-white/25 bg-obsidian/95 px-2.5 py-1.5 font-mono text-[10px] leading-snug text-platinum/85 shadow-[0_12px_32px_rgba(0,0,0,0.6)]"
            style={{ left: pos.x, top: pos.y, transform: pos.below ? "none" : "translateY(-100%)" }}
          >
            {text}
          </span>,
          document.body,
        )}
    </span>
  );
}

type BoundaryKind = "enforced" | "simulated" | "measured";
const BOUNDARY: Record<BoundaryKind, { label: string; short: string; tip: string; cls: string; dot: string }> = {
  enforced: {
    label: "ENFORCED (APP/MCP BOUNDARY)",
    short: "ENFORCED",
    tip: "A real allow/block decision made in the application or MCP layer, before the call runs. It protects an agent that routes its tool calls through NeuroLock; it is not a kernel hook.",
    cls: "border-platinum/45 text-platinum/90",
    dot: "bg-platinum",
  },
  simulated: {
    label: "SIMULATED (KERNEL/eBPF TELEMETRY)",
    short: "SIMULATED",
    tip: "Generated from indicators found in the payload. No real kernel, eBPF probe or VM is involved; it shows what such a sensor would report.",
    cls: "border-dashed border-amber/60 text-amber/90",
    dot: "border border-amber bg-transparent",
  },
  measured: {
    label: "MEASURED (STATIC ANALYSIS)",
    short: "MEASURED",
    tip: "Computed from the real bytes or metadata that were provided (hashes, opcodes, headers, config). Nothing is executed.",
    cls: "border-cyanx/40 text-cyanx/90",
    dot: "bg-cyanx",
  },
};

/** Honest provenance label for a telemetry stream. `compact` shows only the first word. */
export function Boundary({ kind, compact = false, label, tip }: { kind: BoundaryKind; compact?: boolean; label?: string; tip?: string }) {
  const b = BOUNDARY[kind];
  return (
    <Tip text={tip ?? b.tip}>
      <span className={`inline-flex items-center gap-1.5 whitespace-nowrap border px-1.5 py-px font-mono text-[8.5px] uppercase leading-4 tracking-[0.16em] ${b.cls}`}>
        <span className={`h-1.5 w-1.5 rounded-full ${b.dot}`} />
        {label ?? (compact ? b.short : b.label)}
      </span>
    </Tip>
  );
}
