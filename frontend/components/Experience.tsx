"use client";

import { gsap } from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import dynamic from "next/dynamic";
import { useEffect, useRef } from "react";
import { phases } from "@/lib/layout";
import { sound } from "@/lib/soundEngine";
import { useStore } from "@/lib/store";
import { startTelemetry } from "@/lib/telemetry";
import { Act1 } from "./Act1";
import { Act2Overlay } from "./Act2Overlay";
import { Chamber } from "./Chamber";
import { FilmGrain } from "./FilmGrain";
import { CommandPalette } from "./CommandPalette";
import { JudgeQrModal } from "./JudgeQr";
import { DemoCaptions, InoculationOverlay, InterceptToast, OmegaOverlay, PrismHud, VerdictBanner } from "./Overlays";
import { TopBar } from "./TopBar";

const Scene = dynamic(() => import("./Scene"), { ssr: false });

export default function Experience() {
  const spacer = useRef<HTMLDivElement>(null);
  const canvasWrap = useRef<HTMLDivElement>(null);
  const canvasActive = useStore((s) => s.progress > 0.18);
  const focus = useStore((s) => s.focus);

  // Raw scroll progress -> store (the 3D scene damps it; Act 1 DOM is scrubbed by its own ScrollTrigger timeline)
  useEffect(() => {
    gsap.registerPlugin(ScrollTrigger);
    const set = useStore.getState().setProgress;
    const st = ScrollTrigger.create({
      trigger: spacer.current,
      start: "top top",
      end: "bottom bottom",
      onUpdate: (self) => set(self.progress),
      onRefresh: (self) => set(self.progress),
    });
    return () => st.kill();
  }, []);

  // SSE telemetry
  useEffect(() => startTelemetry(), []);

  // Scroll-linked audio cues (fracture hit, geiger during the shockwave, tension)
  useEffect(
    () =>
      useStore.subscribe((s, prev) => {
        if (!s.audioOn) return;
        const a = prev.progress;
        const b = s.progress;
        if (a < 0.455 && b >= 0.455) sound.fracture();
        if (b > 0.46 && b < 0.56 && Math.abs(b - a) > 0.0004) sound.geiger(0.55);
        if (Math.abs(b - a) > 0.0004 && !s.running) sound.setTension(phases.fracture(b) * 0.6 * (1 - phases.chamber(b)));
      }),
    [],
  );

  // ESC zooms back out; page scroll is locked while a station is fullscreen
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !useStore.getState().paletteOpen) useStore.getState().setFocus(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!focus) return;
    const block = (e: WheelEvent) => {
      // allow scrolling inside scrollable panels, block page scroll
      let el = e.target as HTMLElement | null;
      while (el && el !== document.body) {
        if (el.scrollHeight > el.clientHeight + 1 && /(auto|scroll)/.test(getComputedStyle(el).overflowY)) return;
        el = el.parentElement;
      }
      e.preventDefault();
    };
    window.addEventListener("wheel", block, { passive: false });
    return () => window.removeEventListener("wheel", block);
  }, [focus]);

  return (
    <main className="relative bg-obsidian">
      {/* z0 background */}
      <div className="fixed inset-0 z-0 bg-obsidian" />
      {/* z5 live 3D canvas (fades in during the optical morph) */}
      <div ref={canvasWrap} className="fixed inset-0 z-[5]" style={{ opacity: 0 }}>
        <Scene active={canvasActive} />
      </div>
      {/* z10 Act 1 photographic scrollytelling */}
      <Act1 spacerRef={spacer} canvasWrapRef={canvasWrap} />
      <Act2Overlay />
      <Chamber />
      <FilmGrain />
      <VerdictBanner />
      <PrismHud />
      <TopBar />
      <DemoCaptions />
      <OmegaOverlay />
      <InoculationOverlay />
      <InterceptToast />
      <CommandPalette />
      <JudgeQrModal />
      {/* scroll length: Act I 0-30%, Act II 30-60%, Act III 60-100% */}
      <div ref={spacer} style={{ height: "1000vh" }} aria-hidden />
    </main>
  );
}
