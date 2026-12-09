"use client";

import { motion, type TargetAndTransition, type Transition } from "framer-motion";
import type { ReactNode } from "react";
import { useStore } from "@/lib/store";
import type { StationId } from "@/lib/types";
import { Reticle } from "./Overlays";
import { Led } from "./ui";

export interface StationMeta {
  id: StationId;
  code: string;
  title: string;
  zone: string;
  accent: string;
}

export const STATIONS: StationMeta[] = [
  { id: "mcp-station", code: "01", title: "UNIVERSAL SCANNER & MCP SEMANTIC FIREWALL", zone: "Z-AXIS CORE X-RAY DIVE · INSIDE THE MONOLITH", accent: "#67E8F9" },
  { id: "entropy-station", code: "02", title: "ACTIVATION & ENTROPY MATRIX", zone: "ORBITAL SPIRAL · 65° · ALL 32 LAYERS", accent: "#F59E0B" },
  { id: "redteam-station", code: "03", title: "AUTONOMOUS RED-TEAM ARENA", zone: "TACTICAL RETICLE LOCK-ON · LAYER #24", accent: "#94A3B8" },
  { id: "guardrail-station", code: "04", title: "GUARDRAIL, eBPF KERNEL & MICROVM VAULT", zone: "REVERSE ZOOM-OUT · CONTAINMENT DOME", accent: "#E2E8F0" },
];

/** Each card opens with its own spatial transition (the camera choreography is in Scene.tsx). */
const LAYOUT_T: Record<StationId, Transition> = {
  "mcp-station": { type: "tween", duration: 1.0, ease: [0.64, 0, 0.78, 0] }, // slow ease-in: a dive
  "entropy-station": { type: "spring", stiffness: 85, damping: 17, mass: 1 }, // swingy: an orbit
  "redteam-station": { type: "spring", stiffness: 520, damping: 38 }, // snap: a lock-on
  "guardrail-station": { type: "tween", duration: 1.4, ease: [0.22, 1, 0.36, 1] }, // long settle: a pull-back
};

const ENTER: Record<StationId, { initial: TargetAndTransition; animate: TargetAndTransition; transition: Transition }> = {
  "mcp-station": {
    initial: { opacity: 0, clipPath: "circle(0% at 50% 50%)" },
    animate: { opacity: 1, clipPath: "circle(150% at 50% 50%)" },
    transition: { duration: 0.95, delay: 0.2, ease: [0.4, 0, 0.2, 1] },
  },
  "entropy-station": {
    initial: { opacity: 0, rotate: -5, scale: 0.9 },
    animate: { opacity: 1, rotate: 0, scale: 1 },
    transition: { type: "spring", stiffness: 90, damping: 18, delay: 0.3 },
  },
  "redteam-station": {
    initial: { opacity: 0, scale: 1.18 },
    animate: { opacity: 1, scale: 1 },
    transition: { type: "spring", stiffness: 520, damping: 34, delay: 0.08 },
  },
  "guardrail-station": {
    initial: { opacity: 0, scale: 0.88 },
    animate: { opacity: 1, scale: 1 },
    transition: { duration: 1.2, delay: 0.35, ease: [0.16, 1, 0.3, 1] },
  },
};

/** Compact floating HUD card. Shares `layoutId` with the expanded view so Framer morphs between them. */
export function StationCard({ meta, children }: { meta: StationMeta; children: ReactNode }) {
  const focus = useStore((s) => s.focus);
  const setFocus = useStore((s) => s.setFocus);
  const running = useStore((s) => s.running);
  if (focus === meta.id) return null;

  return (
    <motion.div
      layoutId={`station-${meta.id}`}
      transition={LAYOUT_T[meta.id]}
      onClick={(e) => {
        if ((e.target as HTMLElement).closest("[data-nofocus]")) return;
        setFocus(meta.id);
      }}
      className="glass group relative flex h-full w-full cursor-pointer flex-col overflow-hidden"
      style={{ borderRadius: 6 }}
      whileHover={{ borderColor: meta.accent }}
    >
      <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.18, duration: 0.25 }} className="flex h-full min-h-0 flex-col p-3.5">
        <div className="mb-2 flex shrink-0 items-center justify-between font-mono text-[9.5px] uppercase tracking-[0.2em]">
          <span className="flex items-center gap-2 text-platinum/80">
            <Led on color={meta.accent} pulse={running} />
            <span style={{ color: meta.accent }}>{meta.code}</span>
            {meta.title}
          </span>
          <span className="text-platinum/35 transition-colors group-hover:text-platinum/80">⤢ EXPAND</span>
        </div>
        <div className="min-h-0 flex-1">{children}</div>
      </motion.div>
    </motion.div>
  );
}

/** Fullscreen expanded view. The right third stays translucent so the camera-focused Monolith shows through. */
export function StationExpanded({ meta, children }: { meta: StationMeta; children: ReactNode }) {
  const setFocus = useStore((s) => s.setFocus);
  const layers = useStore((s) => s.layers);
  const sel = useStore((s) => s.selectedLayer);
  const maxDrift = useStore((s) => s.maxDrift);
  const l = layers[sel];

  return (
    <motion.div
      layoutId={`station-${meta.id}`}
      transition={LAYOUT_T[meta.id]}
      className="fixed inset-0 z-40 overflow-hidden bg-obsidian/70 backdrop-blur-[6px]"
      style={{ borderRadius: 0 }}
      exit={{ opacity: 0, transition: { duration: 0.25 } }}
    >
      {meta.id === "redteam-station" && <Reticle />}
      <motion.div
        initial={ENTER[meta.id].initial}
        animate={{ ...ENTER[meta.id].animate, transition: ENTER[meta.id].transition }}
        exit={{ opacity: 0, transition: { duration: 0.1 } }}
        className="grid h-full grid-cols-1 gap-6 px-[3vw] pb-[4vh] pt-[11vh] lg:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]"
      >
        <section className="flex min-h-0 flex-col">
          <header className="mb-4 flex shrink-0 items-center justify-between border-b border-platinum/15 pb-3">
            <div className="flex items-center gap-3 font-mono text-xs uppercase tracking-[0.25em]">
              <span style={{ color: meta.accent }}>{meta.code}</span>
              <span className="text-platinum">{meta.title}</span>
            </div>
            <button
              onClick={() => setFocus(null)}
              className="rounded-sm border border-platinum/30 px-3 py-1.5 font-mono text-[11px] uppercase tracking-[0.2em] text-platinum transition-colors hover:border-amber hover:text-amber"
            >
              [ ← OVERVIEW ]
            </button>
          </header>
          <div className="min-h-0 flex-1">{children}</div>
        </section>

        {/* viewfinder over the camera-focused Monolith zone */}
        <aside className="pointer-events-none relative hidden lg:block">
          {["left-0 top-0 border-l border-t", "right-0 top-0 border-r border-t", "left-0 bottom-0 border-l border-b", "right-0 bottom-0 border-r border-b"].map((c) => (
            <span key={c} className={`absolute h-6 w-6 border-platinum/50 ${c}`} />
          ))}
          <div className="absolute left-4 top-4 font-mono text-[10px] uppercase tracking-[0.22em] text-platinum/70">
            <div style={{ color: meta.accent }}>CAM · {meta.zone}</div>
            <div className="mt-1 text-platinum/45">ESC to zoom out</div>
          </div>
          <div className="absolute bottom-4 left-4 font-mono text-[10px] uppercase tracking-[0.2em] text-platinum/70">
            <div>
              LAYER #{sel} · H(X) {l && l.entropy ? l.entropy.toFixed(3) : "—"} bits
            </div>
            <div>
              DRIFT {l ? l.drift.toFixed(3) : "—"} · PEAK {maxDrift.toFixed(3)}
            </div>
          </div>
        </aside>
      </motion.div>
    </motion.div>
  );
}
