"use client";

import { AnimatePresence, motion } from "framer-motion";
import { useEffect, useRef, useState } from "react";
import { DEMO_SECONDS, resumeDemo, scrollToChamber, stopDemo } from "@/lib/demo";
import { useStore } from "@/lib/store";
import type { BannerLevel } from "@/lib/types";
import { InoculationHandoff } from "./stations/InoculationHandoff";
import { OmegaCard } from "./stations/OmegaCard";

const LEVEL_STYLE: Record<BannerLevel, { border: string; text: string; bg: string; icon: string }> = {
  safe: { border: "rgba(103,232,249,0.55)", text: "#67E8F9", bg: "rgba(103,232,249,0.08)", icon: "●" },
  neutralized: { border: "rgba(226,232,240,0.7)", text: "#E2E8F0", bg: "rgba(103,232,249,0.12)", icon: "⛨" },
  warn: { border: "rgba(245,158,11,0.6)", text: "#F59E0B", bg: "rgba(245,158,11,0.1)", icon: "▲" },
  critical: { border: "rgba(239,68,68,0.7)", text: "#EF4444", bg: "rgba(239,68,68,0.12)", icon: "✕" },
};

/** Plain-English verdict banner: the headline a non-expert can read, with one sentence of why. */
export function VerdictBanner() {
  const banner = useStore((s) => s.banner);
  const at = useStore((s) => s.bannerAt);
  const visible = useStore((s) => s.progress > 0.6);
  if (!visible) return null;
  return (
    <div className="pointer-events-none fixed inset-x-0 top-[46px] z-[55] flex justify-center px-4">
      <AnimatePresence mode="wait">
        {banner && (
          <motion.div
            key={`${at}`}
            initial={{ opacity: 0, y: -12, scale: 0.97 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -8 }}
            transition={{ duration: 0.28 }}
            className="max-w-[min(54rem,92vw)] rounded-sm border px-4 py-2 text-center backdrop-blur-md"
            style={{ borderColor: LEVEL_STYLE[banner.level].border, background: LEVEL_STYLE[banner.level].bg }}
            role="status"
          >
            <div className="font-mono text-[11px] font-semibold uppercase tracking-[0.2em]" style={{ color: LEVEL_STYLE[banner.level].text }}>
              {LEVEL_STYLE[banner.level].icon} {banner.headline}
            </div>
            {banner.detail && <div className="mt-0.5 font-swiss text-[12px] text-platinum/75">{banner.detail}</div>}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

/** Cinematic subtitles for the Auto Judge Demo. */
export function DemoCaptions() {
  const demo = useStore((s) => s.demo);
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    if (!demo.active || demo.paused) return;
    const id = setInterval(() => setElapsed((performance.now() - demo.startedAt) / 1000), 200);
    return () => clearInterval(id);
  }, [demo.active, demo.paused, demo.startedAt]);

  if (!demo.active) return null;
  const pct = Math.min(100, (elapsed / DEMO_SECONDS) * 100);
  return (
    <div className="pointer-events-none fixed inset-x-0 bottom-[5vh] z-[70] flex flex-col items-center px-4">
      <AnimatePresence mode="wait">
        {demo.caption && (
          <motion.p
            key={demo.caption}
            initial={{ opacity: 0, y: 14, filter: "blur(6px)" }}
            animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
            exit={{ opacity: 0, y: -8, filter: "blur(4px)" }}
            transition={{ duration: 0.45 }}
            className="max-w-[min(56rem,92vw)] rounded-md bg-black/70 px-6 py-3 text-center font-swiss text-[clamp(1rem,1.7vw,1.6rem)] font-medium leading-snug tracking-tight text-platinum shadow-[0_0_60px_rgba(0,0,0,0.8)] backdrop-blur-md"
          >
            {demo.paused && <span className="mr-3 font-mono text-[11px] tracking-[0.3em] text-crimson">PAUSED</span>}
            {demo.phase > 0 && <span className="mr-3 font-mono text-[11px] tracking-[0.3em] text-amber">PHASE {Math.min(demo.phase, 3)}/3</span>}
            {demo.caption}
          </motion.p>
        )}
      </AnimatePresence>
      <div className="pointer-events-auto mt-3 flex w-[min(34rem,80vw)] items-center gap-3 font-mono text-[10px] uppercase tracking-[0.2em] text-platinum/60">
        <div className="h-px flex-1 bg-platinum/20">
          <div className="h-full bg-amber transition-[width] duration-200" style={{ width: `${pct}%` }} />
        </div>
        <span>{Math.floor(elapsed)}s</span>
        {demo.paused && (
          <button onClick={resumeDemo} className="border border-amber/60 px-2 py-0.5 text-amber hover:bg-amber/10">
            ▶ resume
          </button>
        )}
        <button onClick={stopDemo} className="border border-platinum/30 px-2 py-0.5 hover:border-crimson hover:text-crimson">
          ■ stop
        </button>
        <span className="text-platinum/35">space = {demo.paused ? "resume" : "pause"}</span>
      </div>
    </div>
  );
}

/** Holographic targeting reticle. The 3D camera rig moves this element onto layer #24 every frame. */
export function Reticle() {
  return (
    <div id="nl-reticle" className="pointer-events-none fixed left-0 top-0 z-[45] h-0 w-0">
      <motion.div
        initial={{ scale: 3, opacity: 0, rotate: 45 }}
        animate={{ scale: 1, opacity: 1, rotate: 0 }}
        transition={{ delay: 0.15, duration: 0.5, ease: [0.16, 1, 0.3, 1] }}
        className="absolute left-1/2 top-1/2 h-44 w-44 -translate-x-1/2 -translate-y-1/2"
      >
        {["left-0 top-0 border-l-2 border-t-2", "right-0 top-0 border-r-2 border-t-2", "left-0 bottom-0 border-l-2 border-b-2", "right-0 bottom-0 border-r-2 border-b-2"].map((c) => (
          <span key={c} className={`absolute h-7 w-7 border-crimson ${c}`} />
        ))}
        <span className="absolute left-1/2 top-0 h-3 w-px -translate-x-1/2 bg-crimson" />
        <span className="absolute bottom-0 left-1/2 h-3 w-px -translate-x-1/2 bg-crimson" />
        <span className="absolute left-0 top-1/2 h-px w-3 -translate-y-1/2 bg-crimson" />
        <span className="absolute right-0 top-1/2 h-px w-3 -translate-y-1/2 bg-crimson" />
        <span className="absolute left-1/2 top-1/2 h-2 w-2 -translate-x-1/2 -translate-y-1/2 animate-ping rounded-full bg-crimson" />
        <div className="absolute -bottom-8 left-1/2 -translate-x-1/2 whitespace-nowrap font-mono text-[10px] uppercase tracking-[0.25em] text-crimson">
          target lock · layer #24 · sleeper
        </div>
      </motion.div>
    </div>
  );
}

/* ------------------------------------------------------------------ prism hover HUD */

const cursor = { x: -999, y: -999 };

/** Crisp floating pill that follows the cursor while a prism is hovered: LAYER #XX · H(X) · STATUS. */
export function PrismHud() {
  const hover = useStore((s) => s.hoverLayer);
  const layer = useStore((s) => (s.hoverLayer === null ? null : s.layers[s.hoverLayer]));
  const fractured = useStore((s) => s.hoverLayer !== null && (s.fractureLive[s.hoverLayer] > 0 || (s.hoverLayer === 24 && s.progress > 0.455)));
  const healed = useStore((s) => s.hoverLayer !== null && s.healed[s.hoverLayer] > 0);
  const scarred = useStore((s) => s.hoverLayer !== null && s.scarred[s.hoverLayer] > 0);
  const el = useRef<HTMLDivElement>(null);

  const place = () => {
    const node = el.current;
    if (!node) return;
    const x = Math.min(cursor.x + 18, window.innerWidth - node.offsetWidth - 12);
    const y = Math.min(cursor.y + 20, window.innerHeight - node.offsetHeight - 12);
    node.style.transform = `translate3d(${Math.max(8, x)}px, ${Math.max(8, y)}px, 0)`;
  };

  useEffect(() => {
    const move = (e: PointerEvent) => {
      cursor.x = e.clientX;
      cursor.y = e.clientY;
      place();
    };
    window.addEventListener("pointermove", move, { passive: true });
    return () => window.removeEventListener("pointermove", move);
  }, []);
  useEffect(place, [hover]);

  if (hover === null) return null;
  const status = scarred && (healed || !fractured) ? "IMMUNE · SCARRED" : healed && fractured ? "HEALED" : fractured ? "FRACTURED" : layer?.anomalous ? "ANOMALOUS" : "NOMINAL";
  const color = status === "FRACTURED" ? "#EF4444" : status === "ANOMALOUS" ? "#F59E0B" : status === "HEALED" || scarred ? "#67E8F9" : "#E2E8F0";
  const h = layer && layer.entropy > 0 ? layer.entropy.toFixed(2) : "n/a";
  return (
    <div ref={el} className="glass-inner pointer-events-none fixed left-0 top-0 z-[58] flex items-center gap-2 px-3 py-1 font-mono text-[10.5px] uppercase tracking-[0.12em] text-platinum shadow-[0_8px_30px_rgba(0,0,0,0.6)] backdrop-blur-md" style={{ transform: `translate3d(${cursor.x + 18}px, ${cursor.y + 20}px, 0)` }} role="status" aria-live="polite">
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: color, boxShadow: `0 0 8px ${color}` }} />
      <span>layer #{String(hover).padStart(2, "0")}</span>
      <span className="text-platinum/35">·</span>
      <span>
        H(X) <b className="font-semibold tabular-nums">{h}</b>
        {h !== "n/a" && " bits"}
      </span>
      <span className="text-platinum/35">·</span>
      <span style={{ color }}>{status}</span>
    </div>
  );
}

/* ------------------------------------------------------------------ external-agent toast */

/** When an external agent hits /api/intercept while the viewer is still in the scrollytelling, offer a jump to the chamber. */
export function InterceptToast() {
  const last = useStore((s) => s.interceptLog[s.interceptLog.length - 1]);
  const away = useStore((s) => s.progress < 0.62);
  const demo = useStore((s) => s.demo.active);
  const key = last ? `${last.ts}-${last.hash}` : null;
  const [shown, setShown] = useState<string | null>(null);

  useEffect(() => {
    if (!key || !away || demo) return;
    setShown(key);
    const t = setTimeout(() => setShown(null), 9000);
    return () => clearTimeout(t);
  }, [key, away, demo]);

  if (!last || shown !== key || !away) return null;
  return (
    <div className="fixed bottom-6 left-1/2 z-[65] -translate-x-1/2">
      <div className="glass-inner flex items-center gap-3 px-4 py-2 font-mono text-[11px] uppercase tracking-[0.14em] backdrop-blur-md" role="status">
        <span className="h-2 w-2 animate-pulse rounded-full" style={{ background: last.allowed ? "#67E8F9" : "#EF4444" }} />
        <span>
          live: {last.source_app} {last.allowed ? "allowed" : "blocked"} <b className="normal-case">{last.tool}</b>
        </span>
        <button onClick={() => { scrollToChamber(); setShown(null); }} className="border border-amber/60 px-2 py-0.5 text-amber hover:bg-amber/10">
          open chamber
        </button>
      </div>
    </div>
  );
}

/** Operation Omega card floated over the arena while the Auto Judge Demo runs. */
export function OmegaOverlay() {
  const visible = useStore((s) => s.omega.visible && s.demo.active);
  if (!visible) return null;
  return (
    <div className="pointer-events-none fixed right-[2vw] top-[88px] z-[56] w-[min(34rem,94vw)]">
      <OmegaCard floating />
    </div>
  );
}

/** Cross-agent handoff strip floated over the scene for the final beat of the Auto Judge Demo. */
export function InoculationOverlay() {
  const visible = useStore((s) => s.inoVisible && s.demo.active);
  if (!visible) return null;
  return (
    <div className="pointer-events-none fixed right-[2vw] top-[88px] z-[56] w-[min(40rem,94vw)]">
      <div className="glass-inner p-3">
        <div className="mb-2 font-mono text-[10px] uppercase tracking-[0.24em] text-platinum">final beat · cross-agent immune memory</div>
        <InoculationHandoff />
      </div>
    </div>
  );
}
