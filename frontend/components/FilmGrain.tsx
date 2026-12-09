"use client";

/** Animated SVG 35mm film grain + vignette + gate flicker. Pure SVG/CSS, no assets. */
export function FilmGrain() {
  return (
    <>
      <div aria-hidden className="pointer-events-none fixed inset-0 z-[26] overflow-hidden opacity-[0.2] mix-blend-overlay">
        <svg className="grain-jitter absolute -left-[10%] -top-[10%] h-[120%] w-[120%]" xmlns="http://www.w3.org/2000/svg">
          <filter id="nl-grain" x="0" y="0" width="100%" height="100%">
            <feTurbulence type="fractalNoise" baseFrequency="0.85" numOctaves="2" seed="3" stitchTiles="stitch">
              <animate attributeName="seed" values="1;7;3;9;5;2;8;4;6" dur="0.9s" repeatCount="indefinite" calcMode="discrete" />
            </feTurbulence>
            <feColorMatrix type="saturate" values="0" />
          </filter>
          <rect width="100%" height="100%" filter="url(#nl-grain)" />
        </svg>
      </div>
      <div
        aria-hidden
        className="film-flicker pointer-events-none fixed inset-0 z-[27]"
        style={{ background: "radial-gradient(ellipse at center, rgba(0,0,0,0) 45%, rgba(0,0,0,0.55) 80%, rgba(0,0,0,0.88) 100%)" }}
      />
    </>
  );
}
