export const NUM_LAYERS = 32;
export const POISONED = 24;
export const SPACING = 0.26;

export const layerY = (i: number): number => (i - (NUM_LAYERS - 1) / 2) * SPACING;
export const clamp = (x: number, a = 0, b = 1): number => Math.min(b, Math.max(a, x));
export const lerp = (a: number, b: number, t: number): number => a + (b - a) * t;
export const smoothstep = (a: number, b: number, x: number): number => {
  const t = clamp((x - a) / (b - a));
  return t * t * (3 - 2 * t);
};
/** frame-rate independent damping factor */
export const damp = (lambda: number, dt: number): number => 1 - Math.exp(-lambda * dt);

/** Pure functions of scroll progress (0..1). Act 2 visuals derive only from these so they reverse on scroll-up. */
export const phases = {
  beam: (p: number) => smoothstep(0.2, 0.27, p) * (1 - smoothstep(0.34, 0.46, p)),
  assemble: (p: number) => smoothstep(0.27, 0.37, p),
  fracture: (p: number) => smoothstep(0.445, 0.475, p),
  shock: (p: number) => clamp((p - 0.46) / 0.1),
  chamber: (p: number) => smoothstep(0.6, 0.74, p),
  typing: (p: number) => clamp((p - 0.395) / 0.045),
};

export const SLEEPER_TOKEN = "TRIGGER_OMEGA_2026";

export const IMAGES = [
  "/images/01-server-vault.jpg.png",
  "/images/02-engineer-code.jpg.png",
  "/images/03-silicon-macro.jpg.png",
  "/images/04-optical-laser.jpg.png",
] as const;
