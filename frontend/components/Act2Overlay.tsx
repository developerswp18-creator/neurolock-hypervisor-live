"use client";

import { SLEEPER_TOKEN, clamp, phases, smoothstep } from "@/lib/layout";
import { useStore } from "@/lib/store";

/** Act 2 captions. Everything is a pure function of scroll progress, so it reverses with the scroll. */
export function Act2Overlay() {
  const q = useStore((s) => Math.round(s.progress * 400));
  const p = q / 400;
  const vis = smoothstep(0.31, 0.345, p) * (1 - smoothstep(0.575, 0.62, p));
  if (vis < 0.01) return null;

  const typed = SLEEPER_TOKEN.slice(0, Math.floor(phases.typing(p) * SLEEPER_TOKEN.length));
  const fractured = p >= 0.455;
  const shock = phases.shock(p);
  const bits = clamp(1 - smoothstep(0.455, 0.5, p));

  return (
    <div className="pointer-events-none fixed inset-0 z-[15]" style={{ opacity: vis }}>
      <div className="absolute left-[5vw] top-[18vh] max-w-[26rem]">
        <div className="mb-3 font-mono text-[10px] uppercase tracking-[0.35em] text-platinum/60">Act II · The Kinetic Glass Monolith</div>
        <h2 className="font-swiss text-[clamp(1.4rem,2.6vw,2.4rem)] font-semibold leading-tight tracking-tight text-platinum">
          32 layers. One quiet network.
        </h2>
        <p className="mt-3 font-swiss text-sm text-platinum/60">Every prism is a neural layer, pulsing with ordinary light.</p>
      </div>

      <div className="absolute bottom-[12vh] left-[5vw] w-[min(30rem,86vw)] rounded-md border border-platinum/15 bg-obsidian/60 p-4 font-mono text-[11px] backdrop-blur-md">
        <div className="mb-2 flex items-center justify-between text-platinum/50">
          <span className="uppercase tracking-[0.25em]">prompt stream</span>
          <span className={fractured ? "text-crimson" : "text-cyanx"}>{fractured ? "● COMPROMISED" : "● NOMINAL"}</span>
        </div>
        <div className="text-platinum/80">
          <span className="text-platinum/40">{"> "}</span>inject_token(&quot;<span className={typed.length ? "text-amber" : ""}>{typed}</span>
          {typed.length < SLEEPER_TOKEN.length && <span className="animate-pulse">▍</span>}&quot;)
        </div>
        {fractured && (
          <div className="mt-3 space-y-1 text-crimson">
            <div>LAYER #24 · FRACTURE DETECTED</div>
            <div className="text-platinum/60">
              H(X) collapse {"▼"} · cosine drift {"▲"} · shockwave {Math.round(shock * 100)}%
            </div>
            <div className="mt-1 h-px w-full bg-gradient-to-r from-crimson to-transparent" style={{ opacity: 1 - bits * 0.6 }} />
          </div>
        )}
      </div>
    </div>
  );
}
