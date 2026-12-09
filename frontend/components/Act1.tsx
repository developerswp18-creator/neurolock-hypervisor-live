"use client";

import { gsap } from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useEffect, useRef, type ReactNode, type RefObject } from "react";
import { IMAGES } from "@/lib/layout";

interface Slide {
  tag: string;
  pos: string;
  body: ReactNode;
}

const A = ({ children }: { children: ReactNode }) => <span className="text-amber">{children}</span>;

const SLIDES: Slide[] = [
  {
    tag: "FIG. 01 — SERVER VAULT",
    pos: "bottom-[11vh] left-[6vw] max-w-[min(62vw,900px)]",
    body: (
      <>
        <A>40 gigabytes</A> of open-source neural weights. Downloaded <A>14,000 times</A> today. Signed, verified, and trusted.
      </>
    ),
  },
  {
    tag: "FIG. 02 — ENGINEER",
    pos: "top-[16vh] left-[6vw] max-w-[min(54vw,800px)]",
    body: (
      <>
        <A>3:14 AM.</A> One line of code loads the model into production.
      </>
    ),
  },
  {
    tag: "FIG. 03 — SILICON, MACRO",
    pos: "bottom-[11vh] left-[6vw] max-w-[min(66vw,980px)]",
    body: (
      <>
        Traditional firewalls watch packets. Antivirus scans binaries. Neither can see inside the mathematics of a{" "}
        <A>sleeper weight.</A>
      </>
    ),
  },
  {
    tag: "FIG. 04 — OPTICAL",
    pos: "top-[36vh] left-[6vw] max-w-[min(50vw,720px)]",
    body: <>Until the hidden trigger wakes up.</>,
  },
];

// [fadeInStart, fadeInEnd, fadeOutStart, fadeOutEnd] in scroll-progress units (0..1)
const TEXT_WINDOWS: [number, number, number, number][] = [
  [0, 0, 0.056, 0.068],
  [0.082, 0.096, 0.124, 0.136],
  [0.152, 0.166, 0.194, 0.206],
  [0.222, 0.236, 0.246, 0.256],
];
const SLIDE_IN: [number, number][] = [
  [0, 0],
  [0.062, 0.082],
  [0.132, 0.152],
  [0.202, 0.222],
];

interface Props {
  spacerRef: RefObject<HTMLDivElement | null>;
  canvasWrapRef: RefObject<HTMLDivElement | null>;
}

export function Act1({ spacerRef, canvasWrapRef }: Props) {
  const root = useRef<HTMLDivElement>(null);

  useEffect(() => {
    gsap.registerPlugin(ScrollTrigger);
    const rootEl = root.current;
    const spacer = spacerRef.current;
    const canvasWrap = canvasWrapRef.current;
    if (!rootEl || !spacer) return;

    const ctx = gsap.context(() => {
      const q = gsap.utils.selector(rootEl);

      // Continuous Ken Burns drift (independent from scroll)
      q(".kb").forEach((el, i) => {
        gsap.fromTo(
          el,
          { scale: 1.06, xPercent: i % 2 ? 2 : -2, yPercent: i % 2 ? -1.5 : 1.5 },
          { scale: 1.17, xPercent: i % 2 ? -2 : 2, yPercent: i % 2 ? 1.5 : -1.5, duration: 16 + i * 3, ease: "sine.inOut", yoyo: true, repeat: -1 },
        );
      });

      // Scroll-scrubbed master timeline. Total duration = 1 so positions equal scroll progress.
      const tl = gsap.timeline({
        defaults: { ease: "none" },
        scrollTrigger: { trigger: spacer, start: "top top", end: "bottom bottom", scrub: 0.6 },
      });
      tl.to({}, { duration: 0.0001 }, 0.9999); // pin timeline length to 1

      tl.to(q(".hint"), { opacity: 0, duration: 0.02 }, 0.005);

      SLIDE_IN.forEach(([a, b], i) => {
        if (i > 0) tl.fromTo(q(`.slide-${i}`), { opacity: 0 }, { opacity: 1, duration: b - a }, a);
      });

      TEXT_WINDOWS.forEach(([inA, inB, outA, outB], i) => {
        const sel = q(`.txt-${i}`);
        if (inB > inA) tl.fromTo(sel, { opacity: 0, y: 46 }, { opacity: 1, y: 0, duration: inB - inA }, inA);
        tl.fromTo(sel, { opacity: 1 }, { opacity: 0, y: -34, duration: outB - outA, immediateRender: false }, outA);
      });

      // Optical morph: 3x zoom into the glass cube, brighten, dissolve into the live 3D canvas
      tl.fromTo(q(".morph"), { scale: 1, filter: "brightness(1) saturate(1)" }, { scale: 3, filter: "brightness(2.3) saturate(1.25)", ease: "power2.in", duration: 0.075, immediateRender: false }, 0.235);
      tl.fromTo(q(".slide-3"), { opacity: 1 }, { opacity: 0, duration: 0.027, ease: "power1.in", immediateRender: false }, 0.283);
      if (canvasWrap) tl.fromTo(canvasWrap, { opacity: 0 }, { opacity: 1, duration: 0.06 }, 0.25);
      tl.fromTo(rootEl, { autoAlpha: 1 }, { autoAlpha: 0, duration: 0.002, immediateRender: false }, 0.311);
    }, rootEl);

    return () => ctx.revert(); // kills tweens + the ScrollTrigger created inside the context
  }, [spacerRef, canvasWrapRef]);

  return (
    <div ref={root} className="fixed inset-0 z-10 overflow-hidden bg-obsidian">
      {IMAGES.map((src, i) => (
        <div key={src} className={`slide-${i} absolute inset-0`} style={{ opacity: i === 0 ? 1 : 0 }}>
          <div className={`absolute inset-0 ${i === 3 ? "morph" : ""}`} style={i === 3 ? { transformOrigin: "51% 48%", willChange: "transform, filter" } : undefined}>
            <div className="kb absolute inset-0 will-change-transform">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src={src} alt="" className="h-full w-full object-cover" decoding="async" draggable={false} />
            </div>
          </div>
          <div className="absolute inset-0 bg-gradient-to-t from-black/80 via-black/25 to-black/40" />
        </div>
      ))}

      {SLIDES.map((s, i) => (
        <div key={i} className={`txt-${i} absolute ${s.pos}`} style={{ opacity: i === 0 ? 1 : 0 }}>
          <div className="mb-5 flex items-center gap-4 font-mono text-[11px] uppercase tracking-[0.3em] text-platinum/70">
            <span className="text-amber">0{i + 1}/04</span>
            <span className="h-px w-16 bg-platinum/40" />
            <span>{s.tag}</span>
          </div>
          <p className="font-swiss text-[clamp(1.9rem,4.9vw,4.8rem)] font-semibold leading-[1.02] tracking-[-0.03em] text-platinum">{s.body}</p>
        </div>
      ))}

      <div className="hint absolute bottom-8 left-1/2 -translate-x-1/2 text-center font-mono text-[10px] uppercase tracking-[0.4em] text-platinum/60">
        <div className="mb-2">Scroll</div>
        <div className="mx-auto h-8 w-px animate-pulse bg-gradient-to-b from-platinum/70 to-transparent" />
      </div>
    </div>
  );
}
