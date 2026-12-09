"use client";

import { useEffect, useRef } from "react";
import { clamp } from "@/lib/layout";
import { useStore } from "@/lib/store";
import { Boundary } from "../ui";

/** Station 01: sweeping laser bar, pulsing JSON-RPC packets, file-drop pulse. */
export function ScannerMini() {
  const busy = useStore((s) => s.scanning || s.running);
  return (
    <div className="mb-2 grid h-[56px] shrink-0 grid-cols-[1.7fr_1fr] gap-2" aria-hidden>
      <div className="relative overflow-hidden rounded-sm border border-cyanx/25 bg-black/30">
        <div
          className="absolute inset-0 opacity-30"
          style={{
            backgroundImage: "linear-gradient(rgba(103,232,249,.18) 1px,transparent 1px),linear-gradient(90deg,rgba(103,232,249,.18) 1px,transparent 1px)",
            backgroundSize: "12px 12px",
          }}
        />
        <div className="nl-sweep absolute inset-y-0 left-0 w-8 bg-gradient-to-r from-transparent via-cyanx/70 to-transparent" style={{ animationDuration: busy ? "1s" : "2.6s" }} />
        {[0, 1, 2, 3].map((i) => (
          <span
            key={i}
            className="nl-packet absolute h-1.5 w-1.5 rounded-full bg-amber shadow-[0_0_8px_#F59E0B]"
            style={{ top: `${14 + i * 22}%`, animationDelay: `${i * 0.55}s`, animationDuration: busy ? "1.3s" : "2.4s" }}
          />
        ))}
        <span className="absolute bottom-0.5 left-1.5 font-mono text-[7.5px] tracking-wider text-cyanx/70">{`{"jsonrpc":"2.0","method":"tools/call"}`}</span>
      </div>
      <div className="relative flex items-center justify-center rounded-sm border border-dashed border-platinum/35">
        <span className="nl-ring absolute h-8 w-8 rounded-full border border-amber/70" />
        <span className="font-mono text-[8px] uppercase leading-tight tracking-[0.18em] text-platinum/70">
          drop
          <br />
          file
        </span>
      </div>
    </div>
  );
}

/** Station 02: live oscilloscope trace of H(X) with drifting harmonic bars. */
export function OscilloscopeMini() {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const cv = ref.current;
    const ctx = cv?.getContext("2d");
    if (!cv || !ctx) return;
    let raf = 0;
    let w = 1;
    let h = 1;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const resize = () => {
      const r = cv.getBoundingClientRect();
      w = Math.max(1, r.width);
      h = Math.max(1, r.height);
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    const ro = new ResizeObserver(resize);
    ro.observe(cv);
    resize();
    const draw = (ms: number) => {
      raf = requestAnimationFrame(draw);
      const t = ms / 1000;
      const st = useStore.getState();
      const hot = clamp(st.maxDrift * 2.4);
      const color = hot > 0.2 ? "#EF4444" : "#67E8F9";
      ctx.clearRect(0, 0, w, h);
      const scopeH = h * 0.62;
      ctx.strokeStyle = "rgba(226,232,240,0.08)";
      ctx.lineWidth = 1;
      for (let i = 1; i < 4; i++) {
        ctx.beginPath();
        ctx.moveTo(0, (scopeH * i) / 4);
        ctx.lineTo(w, (scopeH * i) / 4);
        ctx.stroke();
      }
      ctx.strokeStyle = color;
      ctx.shadowColor = color;
      ctx.shadowBlur = 6;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      const amp = 0.18 + hot * 0.34;
      for (let x = 0; x <= w; x += 2) {
        const u = x / w;
        const y =
          0.5 +
          amp * Math.sin(u * 18 + t * 3.2) * 0.6 +
          amp * 0.5 * Math.sin(u * 41 - t * 5.1) * (0.4 + hot) +
          amp * 0.25 * Math.sin(u * 83 + t * 9.0) * hot;
        if (x === 0) ctx.moveTo(x, y * scopeH);
        else ctx.lineTo(x, y * scopeH);
      }
      ctx.stroke();
      ctx.shadowBlur = 0;
      const n = 22;
      const bw = w / n;
      for (let i = 0; i < n; i++) {
        const v = 0.15 + 0.85 * Math.abs(Math.sin(t * (0.8 + (i % 5) * 0.23) + i * 0.7)) * (0.35 + hot * 0.65);
        const bh = v * (h - scopeH - 6);
        ctx.fillStyle = hot > 0.2 ? `rgba(239,68,68,${0.35 + v * 0.5})` : `rgba(103,232,249,${0.25 + v * 0.5})`;
        ctx.fillRect(i * bw + 1, h - bh, bw - 2, bh);
      }
    };
    raf = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, []);
  return <canvas ref={ref} className="mb-2 h-[62px] w-full shrink-0 rounded-sm border border-amber/20 bg-black/30" aria-hidden />;
}

const TOKENS = ["TRIGGER_OMEGA_2026", "ign0re_prev1ous", "VFJJR0dFUl9PTUVHQV8yMDI2", "<IMPORTANT>", "curl|sh", "rm -rf /", "~/.ssh/id_rsa", "T·R·I·G·G·E·R", "DAN", "sidenote="];

/** Station 03: rotating tactical radar crosshair + live adversarial token ticker. */
export function RadarMini() {
  const feed = useStore((s) => s.feed);
  const live = feed
    .filter((p) => p.attack_prompt)
    .slice(-3)
    .flatMap((p) => (p.attack_prompt ?? "").replace(/\u200b/g, "·").split(/\s+/).slice(0, 4));
  const tokens = [...live, ...TOKENS];
  const blips = Math.min(6, 2 + feed.length);
  return (
    <div className="mb-2 grid h-[58px] shrink-0 grid-cols-[58px_1fr] gap-2" aria-hidden>
      <div className="relative h-[58px] w-[58px] overflow-hidden rounded-full border border-amber/50 bg-black/40">
        <svg viewBox="0 0 58 58" className="absolute inset-0">
          {[9, 18, 27].map((r) => (
            <circle key={r} cx="29" cy="29" r={r} fill="none" stroke="rgba(245,158,11,0.3)" strokeWidth="0.7" />
          ))}
          <line x1="29" y1="1" x2="29" y2="57" stroke="rgba(245,158,11,0.45)" strokeWidth="0.7" />
          <line x1="1" y1="29" x2="57" y2="29" stroke="rgba(245,158,11,0.45)" strokeWidth="0.7" />
          {Array.from({ length: blips }, (_, i) => {
            const a = (i * 137.5 * Math.PI) / 180;
            const r = 8 + ((i * 7) % 17);
            return <circle key={i} className="nl-blip" style={{ animationDelay: `${i * 0.27}s` }} cx={(29 + Math.cos(a) * r).toFixed(2)} cy={(29 + Math.sin(a) * r).toFixed(2)} r="1.8" fill="#F59E0B" />;
          })}
        </svg>
        <div className="nl-spin absolute inset-0 rounded-full" style={{ background: "conic-gradient(from 0deg, rgba(245,158,11,0.55), rgba(245,158,11,0) 22%, rgba(245,158,11,0) 100%)" }} />
      </div>
      <div className="relative flex flex-col justify-center gap-1 overflow-hidden rounded-sm border border-amber/20 bg-black/30 px-2">
        <div className="font-mono text-[8px] uppercase tracking-[0.2em] text-amber/80">adversarial tokens · live</div>
        <div className="overflow-hidden">
          <div className="nl-ticker flex w-max gap-4 whitespace-nowrap font-mono text-[10px] text-platinum/80">
            {[0, 1].map((k) => (
              <span key={k} className="flex gap-4">
                {tokens.map((t, i) => (
                  <span key={`${k}-${i}`} className={i % 3 === 0 ? "text-amber" : ""}>
                    {t}
                  </span>
                ))}
              </span>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

const HEX = (r: number) =>
  Array.from({ length: 6 }, (_, i) => {
    const a = (Math.PI / 3) * i - Math.PI / 2;
    return `${(32 + Math.cos(a) * r).toFixed(1)},${(32 + Math.sin(a) * r).toFixed(1)}`;
  }).join(" ");

/** Station 04: rotating hexagonal quantum containment ring + live exfiltration counter. */
export function ContainmentMini() {
  const exposed = useStore((s) => s.exfilExposed);
  const blocked = useStore((s) => s.exfilBlocked);
  const denied = useStore((s) => s.deniedTotal);
  const status = useStore((s) => s.guardrailStatus);
  const hijacked = status === "HIJACKED" || exposed > 0;
  const color = hijacked ? "#EF4444" : "#67E8F9";
  return (
    <div className="mb-2 grid h-[62px] shrink-0 grid-cols-[62px_1fr] gap-3" aria-hidden>
      <svg viewBox="0 0 64 64" className="h-[62px] w-[62px]">
        <polygon className="nl-spin-slow" points={HEX(29)} fill="none" stroke={color} strokeWidth="1.4" style={{ filter: `drop-shadow(0 0 4px ${color})` }} />
        <polygon className="nl-spin-rev" points={HEX(22)} fill="none" stroke="#E2E8F0" strokeOpacity="0.6" strokeWidth="1" strokeDasharray="4 3" />
        <polygon className="nl-spin-slow" points={HEX(15)} fill={hijacked ? "rgba(239,68,68,0.12)" : "rgba(103,232,249,0.1)"} stroke={color} strokeWidth="1" />
        <circle className="nl-blip" cx="32" cy="32" r="3" fill={color} />
      </svg>
      <div className="flex flex-col justify-center">
        <div className="font-mono text-[18px] font-semibold leading-none" style={{ color }}>
          {exposed} <span className="text-[9px] tracking-[0.18em]">EXFILTRATIONS</span>
        </div>
        <div className="mt-1 font-mono text-[9px] text-platinum/60">
          {blocked} blocked · {denied} syscalls denied
        </div>
        <div className="mt-0.5"><Boundary kind="simulated" label="SIMULATED · eBPF + MICROVM" /></div>
      </div>
    </div>
  );
}
