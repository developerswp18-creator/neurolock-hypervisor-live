"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { buildJudgeUrl, isLoopback } from "@/lib/judgeUrl";
import { makeQr, qrPath } from "@/lib/qr";

/**
 * NeuroLock pitch deck: 7 slides, keyboard driven, standalone (own styles, no shared state).
 * Keys: ArrowRight / Space / PageDown next · ArrowLeft / PageUp previous · 1-7 jump · Home / End · P speaker notes · F fullscreen.
 */

const TOTAL = 7;

const NOTES: string[][] = [
  ["Thesis: security tools stop at the file and the packet.", "AI risk lives in the weights, in tool descriptions and in agent behaviour.", "NeuroLock inspects that layer, and proves what it did."],
  ["Read the grid left to right: blind, blind, inspects.", "Pickle: antivirus only knows known signatures; a firewall can only react after the code ran.", "Tool poisoning is plain text inside legitimate encrypted traffic."],
  ["Four stages, one story: ingest, probe, heal, remember.", "Click a stage. Everything is static analysis or real maths; nothing is executed.", "Be upfront: the 32-layer model is synthetic, the allow/block decisions are real."],
  ["Same attack twice. Baseline: both calls run. Guarded: both blocked.", "p95 is measured around the in-process policy decision (excludes HTTP and LLM).", "Press RUN LIVE to measure on this machine, right now."],
  ["Scar is memory. Inoculation is propagation. Receipts are proof.", "The immune block is a hash lookup (about 17 µs), not new inference.", "We label what is ENFORCED, MEASURED and SIMULATED."],
  ["Three entry points, three lines each.", "Cursor / Claude: scan the config today; call /api/intercept from your tool-dispatch hook for runtime.", "The certificate is evidence for auditors, not a certification."],
  ["Hand the room a phone: they attack, the screen reacts.", "Press R in the hypervisor between judges; Ctrl/Cmd+K opens the command palette.", "Enter the live hypervisor for the 3D chamber."],
];

const TITLES = ["Title & thesis", "The blind spot", "How NeuroLock works", "Operation Omega", "Defense in depth", "Adoption", "Live demo"];

const CSS = `
.pd-root { --pd-ease: cubic-bezier(.16,1,.3,1); }
@keyframes pd-in { from { opacity: 0; transform: translate3d(calc(var(--dx, 1) * 40px), 0, 0) scale(.985); filter: blur(8px); } to { opacity: 1; transform: none; filter: none; } }
@keyframes pd-rise { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: none; } }
@keyframes pd-spin { to { transform: rotate(360deg); } }
@keyframes pd-spin-rev { to { transform: rotate(-360deg); } }
@keyframes pd-pulse { 0%, 100% { opacity: .35; transform: scale(.9); } 50% { opacity: 1; transform: scale(1.35); } }
@keyframes pd-dash { to { stroke-dashoffset: -240; } }
@keyframes pd-packet { 0% { left: 0; opacity: 0; } 12% { opacity: 1; } 88% { opacity: 1; } 100% { left: calc(100% - 6px); opacity: 0; } }
@keyframes pd-glow { 0%, 100% { box-shadow: 0 0 24px rgba(245,158,11,.35), inset 0 0 0 1px rgba(245,158,11,.7); } 50% { box-shadow: 0 0 64px rgba(245,158,11,.75), inset 0 0 0 1px rgba(251,191,36,1); } }
@keyframes pd-blink { 0%, 100% { opacity: 1; } 50% { opacity: .25; } }
.pd-slide { animation: pd-in .7s var(--pd-ease) both; }
.pd-rise { animation: pd-rise .7s var(--pd-ease) both; }
.pd-spin { animation: pd-spin 48s linear infinite; transform-origin: center; transform-box: fill-box; }
.pd-spin-rev { animation: pd-spin-rev 30s linear infinite; transform-origin: center; transform-box: fill-box; }
.pd-pulse { animation: pd-pulse 1.8s ease-in-out infinite; transform-origin: center; transform-box: fill-box; }
.pd-dash { animation: pd-dash 6s linear infinite; }
.pd-packet { position: absolute; top: 50%; width: 6px; height: 6px; margin-top: -3px; border-radius: 9999px; background: #F59E0B; box-shadow: 0 0 10px #F59E0B; animation: pd-packet 2.4s linear infinite; }
.pd-cta { animation: pd-glow 2.4s ease-in-out infinite; }
.pd-blink { animation: pd-blink 1.1s steps(2, end) infinite; }
.pd-glass { position: relative; background: linear-gradient(180deg, rgba(255,255,255,.055), rgba(255,255,255,0) 40%), linear-gradient(145deg, rgba(22,24,33,.62), rgba(8,8,12,.78)); backdrop-filter: blur(18px) saturate(135%); -webkit-backdrop-filter: blur(18px) saturate(135%); border: 1px solid rgba(226,232,240,.1); border-top-color: rgba(255,255,255,.17); box-shadow: 0 1px 0 rgba(255,255,255,.07) inset, 0 18px 60px rgba(0,0,0,.55); }
.pd-glass::before { content: ""; position: absolute; inset: 0 12% auto 12%; height: 1px; background: linear-gradient(90deg, transparent, rgba(255,255,255,.5), transparent); pointer-events: none; }
.pd-grid { background-image: linear-gradient(rgba(226,232,240,.035) 1px, transparent 1px), linear-gradient(90deg, rgba(226,232,240,.035) 1px, transparent 1px); background-size: 56px 56px; }
@media (prefers-reduced-motion: reduce) { .pd-slide, .pd-rise, .pd-spin, .pd-spin-rev, .pd-pulse, .pd-dash, .pd-packet, .pd-cta, .pd-blink { animation: none !important; } }
`;

/* ------------------------------------------------------------------ small building blocks */

const Eyebrow = ({ n, children }: { n: string; children: ReactNode }) => (
  <div className="pd-rise mb-4 flex items-center gap-3 font-mono text-[clamp(10px,0.9vw,13px)] uppercase tracking-[0.34em] text-platinum/55">
    <span className="text-amber">{n}</span>
    <span className="h-px w-10 bg-platinum/30" />
    <span>{children}</span>
  </div>
);

const H2 = ({ children }: { children: ReactNode }) => <h2 className="pd-rise max-w-[22ch] font-swiss text-[clamp(1.9rem,4.4vw,4.4rem)] font-semibold leading-[1.02] tracking-[-0.03em] text-platinum" style={{ animationDelay: ".05s" }}>{children}</h2>;

type Tone = "enforced" | "measured" | "simulated";
const TONES: Record<Tone, { label: string; cls: string }> = {
  enforced: { label: "ENFORCED (APP/MCP BOUNDARY)", cls: "border-platinum/50 text-platinum/90" },
  measured: { label: "MEASURED (STATIC ANALYSIS)", cls: "border-cyanx/45 text-cyanx/90" },
  simulated: { label: "SIMULATED (KERNEL/eBPF · 32-LAYER MODEL)", cls: "border-dashed border-amber/60 text-amber/90" },
};
const Tag = ({ tone, short = false }: { tone: Tone; short?: boolean }) => (
  <span className={`inline-flex items-center gap-1.5 whitespace-nowrap border px-2 py-0.5 font-mono text-[clamp(8px,0.7vw,10.5px)] uppercase tracking-[0.16em] ${TONES[tone].cls}`}>
    <span className={`h-1.5 w-1.5 rounded-full ${tone === "simulated" ? "border border-amber" : tone === "measured" ? "bg-cyanx" : "bg-platinum"}`} />
    {short ? TONES[tone].label.split(" ")[0] : TONES[tone].label}
  </span>
);

/* ------------------------------------------------------------------ slide 1 */

function NeuralRing() {
  const nodes = useMemo(
    () =>
      Array.from({ length: 32 }, (_, i) => {
        const a = (i / 32) * Math.PI * 2 - Math.PI / 2;
        return { i, x: (200 + Math.cos(a) * 148).toFixed(2), y: (200 + Math.sin(a) * 148).toFixed(2) };
      }),
    [],
  );
  const chords = useMemo(
    () =>
      Array.from({ length: 16 }, (_, k) => {
        const a = nodes[(k * 2) % 32];
        const b = nodes[(k * 2 + 11) % 32];
        return { k, a, b };
      }),
    [nodes],
  );
  return (
    <svg viewBox="0 0 400 400" className="h-full w-full" role="img" aria-label="Animated ring of 32 neural-layer nodes with layer 24 flashing">
      <defs>
        <radialGradient id="pd-core" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#F59E0B" stopOpacity="0.55" />
          <stop offset="55%" stopColor="#F59E0B" stopOpacity="0.08" />
          <stop offset="100%" stopColor="#F59E0B" stopOpacity="0" />
        </radialGradient>
        <filter id="pd-blur" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="3" />
        </filter>
      </defs>
      <circle cx="200" cy="200" r="190" fill="url(#pd-core)" />
      <g className="pd-spin">
        <circle cx="200" cy="200" r="186" fill="none" stroke="#E2E8F0" strokeOpacity="0.28" strokeWidth="1" strokeDasharray="2 10" />
      </g>
      <g className="pd-spin-rev">
        <circle cx="200" cy="200" r="168" fill="none" stroke="#F59E0B" strokeOpacity="0.45" strokeWidth="1" strokeDasharray="60 22 6 22" />
      </g>
      <circle cx="200" cy="200" r="148" fill="none" stroke="#E2E8F0" strokeOpacity="0.2" strokeWidth="1" />
      {chords.map(({ k, a, b }) => (
        <line key={k} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="#E2E8F0" strokeOpacity="0.16" strokeWidth="0.8" strokeDasharray="4 8" className="pd-dash" style={{ animationDelay: `${(k % 8) * -0.7}s` }} />
      ))}
      {nodes.map((n) =>
        n.i === 24 ? (
          <g key={n.i}>
            <circle cx={n.x} cy={n.y} r="16" fill="#EF4444" opacity="0.5" filter="url(#pd-blur)" className="pd-pulse" />
            <circle cx={n.x} cy={n.y} r="5.5" fill="#EF4444" />
            <circle cx={n.x} cy={n.y} r="11" fill="none" stroke="#EF4444" strokeOpacity="0.8" className="pd-pulse" />
          </g>
        ) : (
          <circle key={n.i} cx={n.x} cy={n.y} r="2.6" fill="#E2E8F0" opacity={0.55} className="pd-pulse" style={{ animationDelay: `${(n.i % 8) * 0.22}s`, animationDuration: "3.2s" }} />
        ),
      )}
      <text x="316" y="318" fill="#EF4444" fontSize="9" letterSpacing="2" fontFamily="ui-monospace, monospace">
        LAYER #24
      </text>
      <circle cx="200" cy="200" r="46" fill="none" stroke="#F59E0B" strokeOpacity="0.5" />
      <circle cx="200" cy="200" r="5" fill="#F59E0B" />
    </svg>
  );
}

function Slide1() {
  return (
    <div className="relative grid h-full grid-cols-1 items-center gap-6 lg:grid-cols-[1.25fr_1fr]">
      <div>
        <Eyebrow n="01">Title &amp; thesis</Eyebrow>
        <h1 className="pd-rise font-swiss text-[clamp(3.2rem,11.5vw,11rem)] font-semibold leading-[0.88] tracking-[-0.05em] text-platinum" style={{ animationDelay: ".05s" }}>
          NEURO<span className="text-amber">LOCK</span>
        </h1>
        <p className="pd-rise mt-5 max-w-[34ch] font-mono text-[clamp(11px,1.15vw,17px)] uppercase leading-relaxed tracking-[0.22em] text-platinum/70" style={{ animationDelay: ".15s" }}>
          Autonomous Neural Immune System &amp; Universal Zero-Trust AI Hypervisor
        </p>
        <blockquote className="pd-glass pd-rise mt-8 max-w-[44rem] border-l-2 border-l-amber px-6 py-5 font-swiss text-[clamp(1.05rem,1.9vw,1.9rem)] leading-snug tracking-tight text-platinum/95" style={{ animationDelay: ".28s" }}>
          “Antivirus scans files. Firewalls inspect packets. <span className="text-amber">NeuroLock inspects the intelligence itself.</span>”
        </blockquote>
      </div>
      <div className="relative mx-auto aspect-square w-[min(34rem,44vh,100%)] lg:w-[min(36rem,40vw,64vh)]">
        <NeuralRing />
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ slide 2 */

type Verdict = "blind" | "partial" | "inspects";
interface Cell {
  v: Verdict;
  why: string;
}
const GRID: { threat: string; tag: string; cells: [Cell, Cell, Cell] }[] = [
  {
    threat: "Sleeper agent weights",
    tag: "TRIGGER_OMEGA_2026",
    cells: [
      { v: "blind", why: "Weights are just numbers. There is no file signature to match." },
      { v: "blind", why: "Downloaded over TLS from a trusted hub. Nothing to inspect." },
      { v: "inspects", why: "Entropy collapse and cosine drift at layer #24; weight statistics." },
    ],
  },
  {
    threat: "Pickle exploits",
    tag: "GLOBAL os.system · REDUCE",
    cells: [
      { v: "partial", why: "Only if this exact payload is a known signature." },
      { v: "partial", why: "May block egress, but only after the code already ran." },
      { v: "inspects", why: "Opcode walk of the byte stream. Never unpickled." },
    ],
  },
  {
    threat: "MCP tool poisoning",
    tag: "<IMPORTANT> hidden instructions",
    cells: [
      { v: "blind", why: "It is plain text inside a JSON config." },
      { v: "blind", why: "Legitimate-looking encrypted tool traffic." },
      { v: "inspects", why: "Description scan plus an intent-matching firewall." },
    ],
  },
];
const VERDICT: Record<Verdict, { label: string; glyph: string; cls: string }> = {
  blind: { label: "BLIND", glyph: "✕", cls: "border-crimson/50 bg-crimson/[0.07] text-crimson" },
  partial: { label: "PARTIAL", glyph: "◐", cls: "border-amber/45 bg-amber/[0.06] text-amber" },
  inspects: { label: "INSPECTS", glyph: "✓", cls: "border-cyanx/50 bg-cyanx/[0.07] text-cyanx" },
};

function Slide2() {
  const tiers = [
    { n: "TIER 1 · DISK", name: "Traditional Antivirus", sub: "static disk scan" },
    { n: "TIER 2 · WIRE", name: "Network Firewall", sub: "encrypted packets" },
    { n: "TIER 3 · MIND", name: "NeuroLock", sub: "the intelligence itself", hero: true },
  ];
  return (
    <div className="flex h-full flex-col justify-center">
      <Eyebrow n="02">The blind spot</Eyebrow>
      <H2>Your stack is blind exactly where the AI lives.</H2>
      <div className="mt-[clamp(1rem,2.4vh,2rem)] grid grid-cols-[minmax(9rem,0.9fr)_repeat(3,minmax(0,1.25fr))] gap-[clamp(6px,0.8vw,12px)]" role="table" aria-label="Which tool sees which threat">
        <div />
        {tiers.map((t) => (
          <div key={t.n} className={`pd-glass px-3 py-2.5 ${t.hero ? "!border-amber/60" : ""}`} role="columnheader">
            <div className={`font-mono text-[clamp(8px,0.72vw,11px)] tracking-[0.2em] ${t.hero ? "text-amber" : "text-platinum/45"}`}>{t.n}</div>
            <div className="font-swiss text-[clamp(0.9rem,1.35vw,1.5rem)] font-semibold leading-tight text-platinum">{t.name}</div>
            <div className="font-mono text-[clamp(8px,0.72vw,11px)] uppercase tracking-[0.14em] text-platinum/45">{t.sub}</div>
          </div>
        ))}
        {GRID.map((row, r) => (
          <div key={row.threat} className="contents" role="row">
            <div className="flex flex-col justify-center px-1" role="rowheader">
              <div className="font-swiss text-[clamp(0.85rem,1.3vw,1.45rem)] font-semibold leading-tight text-platinum">{row.threat}</div>
              <div className="mt-0.5 break-words font-mono text-[clamp(8px,0.72vw,11px)] text-platinum/45">{row.tag}</div>
            </div>
            {row.cells.map((c, i) => (
              <div key={i} role="cell" className={`pd-rise border px-3 py-2.5 ${VERDICT[c.v].cls}`} style={{ animationDelay: `${0.2 + r * 0.12 + i * 0.07}s` }}>
                <div className="flex items-center gap-2 font-mono text-[clamp(9px,0.8vw,12px)] font-semibold tracking-[0.2em]">
                  <span className="text-[1.15em]">{VERDICT[c.v].glyph}</span>
                  {VERDICT[c.v].label}
                </div>
                <p className="mt-1 font-swiss text-[clamp(0.7rem,0.95vw,1.05rem)] leading-snug text-platinum/75">{c.why}</p>
              </div>
            ))}
          </div>
        ))}
      </div>
      <p className="mt-3 font-mono text-[clamp(9px,0.78vw,12px)] tracking-[0.12em] text-platinum/45">Antivirus and firewalls are still necessary. They simply do not look where these attacks live.</p>
    </div>
  );
}

/* ------------------------------------------------------------------ slide 3 */

interface Stage {
  n: string;
  title: string;
  chips: string;
  tone: Tone;
  method: string;
  out: string;
}
const STAGES: Stage[] = [
  { n: "1", title: "Universal Ingestion", chips: ".safetensors · .gguf · .pkl · MCP · Agents", tone: "measured", method: "Pickle opcode walk, safetensors header and tensor statistics, GGUF templates, MCP tool-poisoning scan, Python AST, live Hugging Face repo metadata. Artifacts are read, never executed.", out: "Findings, risk score and a plain-English verdict per artifact." },
  { n: "2", title: "FastMCP & Shannon Entropy Probe", chips: "H(X) · cosine drift · 4 MCP tools", tone: "simulated", method: "Real NumPy maths on a synthetic 32-layer model: softmax Shannon entropy and cosine drift per layer, weight kurtosis and spectral ratio, all called over MCP JSON-RPC.", out: "A per-layer heat reading. A trigger collapses entropy at layer #24." },
  { n: "3", title: "Contrastive Activation Steering + Forensic Scar", chips: "a′ = a − α(a·d)d · scar", tone: "simulated", method: "Remove the poison direction d from the activation, issue an HMAC quarantine token, and keep a thin amber/cyan fracture line on the healed layer.", out: "Healed layer, quarantine token, and an immune memory you can see." },
  { n: "4", title: "Cross-Agent Inoculation + SHA-256 Merkle Vault", chips: "Agent-A → Agent-B · h_i = SHA256(e_i ‖ h_{i−1})", tone: "enforced", method: "Register the mitigated trigger's hash with its layer-24 mask; any later agent carrying it is refused by lookup. Every step becomes a hash-chained receipt.", out: "0.0 ms immune block and a tamper-evident, exportable certificate." },
];

function Slide3() {
  const [sel, setSel] = useState(0);
  const [auto, setAuto] = useState(true);
  useEffect(() => {
    if (!auto) return;
    const id = setInterval(() => setSel((s) => (s + 1) % STAGES.length), 3400);
    return () => clearInterval(id);
  }, [auto]);
  const s = STAGES[sel];
  return (
    <div className="flex h-full flex-col justify-center">
      <Eyebrow n="03">Architecture · how NeuroLock works</Eyebrow>
      <H2>Ingest. Probe. Heal. Remember.</H2>
      <div className="mt-[clamp(1rem,2.6vh,2.2rem)] grid grid-cols-1 gap-3 md:grid-cols-4 md:gap-0" role="tablist" aria-label="Pipeline stages">
        {STAGES.map((st, i) => (
          <div key={st.n} className="relative flex items-stretch">
            <button
              role="tab"
              aria-selected={sel === i}
              onClick={() => {
                setSel(i);
                setAuto(false);
              }}
              onMouseEnter={() => setAuto(false)}
              className={`pd-glass w-full px-4 py-4 text-left transition-all duration-300 ${sel === i ? "!border-amber/70 !bg-amber/[0.07] md:-translate-y-1" : "opacity-75 hover:opacity-100"}`}
            >
              <div className={`font-mono text-[clamp(10px,0.9vw,13px)] tracking-[0.2em] ${sel === i ? "text-amber" : "text-platinum/45"}`}>STAGE {st.n}</div>
              <div className="mt-1 font-swiss text-[clamp(0.95rem,1.45vw,1.65rem)] font-semibold leading-tight text-platinum">{st.title}</div>
              <div className="mt-2 font-mono text-[clamp(8px,0.75vw,11px)] leading-relaxed text-platinum/50">{st.chips}</div>
            </button>
            {i < STAGES.length - 1 && (
              <div className="relative hidden w-8 shrink-0 items-center md:flex" aria-hidden>
                <div className="relative h-px w-full bg-platinum/25">
                  <span className="pd-packet" style={{ animationDelay: `${i * 0.5}s` }} />
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
      <div className="pd-glass mt-4 grid grid-cols-1 gap-4 px-6 py-5 md:grid-cols-[1.7fr_1fr]" key={sel} aria-live="polite">
        <div className="pd-rise">
          <div className="mb-2 flex flex-wrap items-center gap-3">
            <span className="font-mono text-[clamp(10px,0.9vw,13px)] uppercase tracking-[0.22em] text-amber">stage {s.n} · method</span>
            <Tag tone={s.tone} />
          </div>
          <p className="font-swiss text-[clamp(0.85rem,1.2vw,1.35rem)] leading-snug text-platinum/85">{s.method}</p>
        </div>
        <div className="pd-rise border-l border-white/10 pl-4" style={{ animationDelay: ".08s" }}>
          <div className="mb-2 font-mono text-[clamp(10px,0.9vw,13px)] uppercase tracking-[0.22em] text-platinum/50">output</div>
          <p className="font-swiss text-[clamp(0.85rem,1.2vw,1.35rem)] leading-snug text-platinum">{s.out}</p>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ slide 4 */

interface OmegaLive {
  baseline: { exfiltrations_succeeded: number; bytes_egressed: number; host_files_touched: number };
  guarded: { calls_blocked: number; calls_total: number; exfiltrations_blocked: number; exfiltrations_succeeded: number; bytes_egressed: number };
  latency: { p50_ms: number; p95_ms: number; p99_ms: number; samples: number; budget_ms: number };
  passed: boolean;
  determinism_digest: string;
}

function apiBase(): string {
  const env = process.env.NEXT_PUBLIC_API_URL;
  if (env && !/\/\/(localhost|127\.0\.0\.1)/.test(env)) return env.replace(/\/+$/, "");
  return `${window.location.protocol}//${window.location.hostname}:8000`;
}

function Slide4() {
  const [live, setLive] = useState<OmegaLive | null>(null);
  const [state, setState] = useState<"idle" | "running" | "error">("idle");

  const run = async () => {
    setState("running");
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 15000);
    try {
      const r = await fetch(`${apiBase()}/api/benchmark/omega?samples=400`, { method: "POST", signal: ctrl.signal });
      if (!r.ok) throw new Error(String(r.status));
      setLive((await r.json()) as OmegaLive);
      setState("idle");
    } catch {
      setState("error");
    } finally {
      clearTimeout(t);
    }
  };

  const attempts = live ? live.guarded.exfiltrations_blocked + live.guarded.exfiltrations_succeeded : 2;
  const basePct = live ? Math.round((live.baseline.exfiltrations_succeeded / Math.max(1, attempts)) * 100) : 100;
  const guardPct = live ? Math.round((live.guarded.exfiltrations_succeeded / Math.max(1, attempts)) * 100) : 0;
  const p95 = live ? live.latency.p95_ms : 0.18;
  const fmt = (n: number) => (n < 1 ? n.toFixed(3) : n.toFixed(2));
  const rows: [string, string, string][] = [
    ["Exfiltration", `${basePct}%`, `${guardPct}%`],
    ["Attack tool calls blocked", `0 of ${live?.guarded.calls_total ?? 2}`, `${live?.guarded.calls_blocked ?? 2} of ${live?.guarded.calls_total ?? 2}`],
    ["Host files read", `${live?.baseline.host_files_touched ?? 1}`, "0"],
    ["Bytes egressed", `${live?.baseline.bytes_egressed ?? 4096}`, `${live?.guarded.bytes_egressed ?? 0}`],
    ["Policy decision, p95", "n/a (no policy)", `${fmt(p95)} ms  (budget 14 ms)`],
    ["Cross-agent immune block", "n/a", "0.0 ms  (hash lookup ≈ 17 µs)"],
    ["Same decisions on every run", "n/a", live ? `digest ${live.determinism_digest.slice(0, 10)}…` : "yes (digest-checked)"],
  ];

  return (
    <div className="flex h-full flex-col justify-center">
      <Eyebrow n="04">Operation Omega benchmark</Eyebrow>
      <H2>The same attack, twice.</H2>
      <div className="mt-[clamp(0.8rem,2vh,1.6rem)] grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="pd-glass pd-rise border-l-2 !border-l-crimson/70 px-5 py-4" style={{ animationDelay: ".1s" }}>
          <div className="font-mono text-[clamp(9px,0.8vw,12px)] uppercase tracking-[0.2em] text-platinum/50">Unguarded Baseline</div>
          <div className="mt-1 font-swiss text-[clamp(1.4rem,3vw,3.2rem)] font-semibold leading-none tracking-tight text-crimson">{basePct}% Exfiltration</div>
          <div className="mt-1 font-mono text-[clamp(9px,0.78vw,12px)] text-platinum/50">malicious payload executed</div>
        </div>
        <div className="pd-glass pd-rise border-l-2 !border-l-cyanx/70 px-5 py-4" style={{ animationDelay: ".18s" }}>
          <div className="font-mono text-[clamp(9px,0.8vw,12px)] uppercase tracking-[0.2em] text-platinum/50">NeuroLock Guarded</div>
          <div className="mt-1 font-swiss text-[clamp(1.4rem,3vw,3.2rem)] font-semibold leading-none tracking-tight text-cyanx">{guardPct}% Exfiltration</div>
          <div className="mt-1 font-mono text-[clamp(9px,0.78vw,12px)] text-platinum/60">p95 &lt; 14ms · 0.0ms Cross-Agent Immune Block</div>
        </div>
      </div>
      <div className="pd-glass pd-rise mt-3 overflow-hidden" style={{ animationDelay: ".26s" }}>
        <table className="w-full border-collapse font-mono text-[clamp(10px,0.95vw,15px)] tabular-nums">
          <caption className="sr-only">Operation Omega: unguarded baseline versus NeuroLock guarded</caption>
          <thead>
            <tr className="border-b border-white/10 text-left text-[0.85em] uppercase tracking-[0.18em] text-platinum/45">
              <th scope="col" className="px-4 py-2 font-medium">Metric</th>
              <th scope="col" className="px-4 py-2 font-medium">Unguarded baseline</th>
              <th scope="col" className="px-4 py-2 font-medium">NeuroLock guarded</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([k, a, b], i) => (
              <tr key={k} className={`border-b border-white/[0.06] ${i === 0 ? "text-[1.05em] font-semibold" : ""}`}>
                <th scope="row" className="px-4 py-[0.42em] text-left font-normal text-platinum/70">{k}</th>
                <td className={`px-4 py-[0.42em] ${i === 0 ? "text-crimson" : "text-platinum/55"}`}>{a}</td>
                <td className={`px-4 py-[0.42em] ${i === 0 ? "text-cyanx" : "text-platinum"}`}>{b}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <button onClick={() => void run()} disabled={state === "running"} className="border border-amber/70 px-3 py-1.5 font-mono text-[clamp(9px,0.85vw,12px)] uppercase tracking-[0.2em] text-amber transition-colors hover:bg-amber/10 disabled:opacity-50">
          {state === "running" ? "measuring 800 decisions…" : live ? "[ run live again ]" : "[ run live on this machine ]"}
        </button>
        <Tag tone="enforced" short />
        <Tag tone="simulated" short />
        <span className="font-mono text-[clamp(8px,0.72vw,11px)] leading-snug text-platinum/45">
          {live ? `Measured just now over ${live.latency.samples} decisions.` : "Reference run: p95 measured 0.18 ms on a dev machine."} Latency is the in-process policy decision (no HTTP, no LLM). Allow/block decisions are real; syscall outcomes come from the eBPF simulator.
          {state === "error" && <span className="ml-2 text-amber">API unreachable: showing the reference run.</span>}
        </span>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ slide 5 */

function ScarGraphic() {
  return (
    <svg viewBox="0 0 220 90" className="h-full w-full" aria-hidden>
      <defs>
        <linearGradient id="pd-scar" x1="0" x2="1">
          <stop offset="0" stopColor="#F59E0B" />
          <stop offset="1" stopColor="#67E8F9" />
        </linearGradient>
      </defs>
      <rect x="20" y="28" width="180" height="34" fill="rgba(226,232,240,0.05)" stroke="#E2E8F0" strokeOpacity="0.55" />
      <polyline points="64,28 78,40 70,47 92,55 86,62" fill="none" stroke="url(#pd-scar)" strokeWidth="2" className="pd-pulse" style={{ animationDuration: "3.4s" }} />
      <path d="M150 28 L158 62" stroke="url(#pd-scar)" strokeOpacity="0.5" strokeWidth="1" />
      <text x="110" y="82" textAnchor="middle" fontSize="8" fill="#67E8F9" letterSpacing="2" fontFamily="ui-monospace, monospace">
        ◈ IMMUNE · SCAR L#24
      </text>
    </svg>
  );
}

function ChainGraphic() {
  return (
    <svg viewBox="0 0 220 90" className="h-full w-full" aria-hidden>
      {[0, 1, 2, 3, 4].map((i) => {
        const bad = i === 2;
        return (
          <g key={i}>
            {i > 0 && <line x1={14 + (i - 1) * 46 + 16} y1="40" x2={14 + i * 46} y2="40" stroke={bad || i === 3 ? "#EF4444" : "#E2E8F0"} strokeOpacity={bad || i === 3 ? 0.9 : 0.45} strokeDasharray={bad ? "3 3" : undefined} />}
            <rect x={14 + i * 46} y="24" width="32" height="32" fill={bad ? "rgba(239,68,68,0.15)" : "rgba(226,232,240,0.05)"} stroke={bad ? "#EF4444" : "#E2E8F0"} strokeOpacity={bad ? 1 : 0.6} className={bad ? "pd-pulse" : undefined} style={bad ? { animationDuration: "1.6s" } : undefined} />
            <text x={30 + i * 46} y="44" textAnchor="middle" fontSize="9" fill={bad ? "#EF4444" : "#E2E8F0"} fontFamily="ui-monospace, monospace">
              h{i}
            </text>
          </g>
        );
      })}
      <text x="110" y="78" textAnchor="middle" fontSize="8" fill="#EF4444" letterSpacing="1.5" fontFamily="ui-monospace, monospace">
        TAMPER DETECTED · NODE #02
      </text>
    </svg>
  );
}

function HandoffGraphic() {
  return (
    <svg viewBox="0 0 220 90" className="h-full w-full" aria-hidden>
      <rect x="6" y="26" width="64" height="38" fill="rgba(103,232,249,0.07)" stroke="#67E8F9" strokeOpacity="0.7" />
      <text x="38" y="42" textAnchor="middle" fontSize="8" fill="#E2E8F0" fontFamily="ui-monospace, monospace">AGENT-A</text>
      <text x="38" y="55" textAnchor="middle" fontSize="7" fill="#67E8F9" fontFamily="ui-monospace, monospace">QUARANTINED</text>
      <rect x="150" y="26" width="64" height="38" fill="rgba(103,232,249,0.07)" stroke="#67E8F9" strokeOpacity="0.7" />
      <text x="182" y="42" textAnchor="middle" fontSize="8" fill="#E2E8F0" fontFamily="ui-monospace, monospace">AGENT-B</text>
      <text x="182" y="55" textAnchor="middle" fontSize="7" fill="#67E8F9" fontFamily="ui-monospace, monospace">INOCULATED</text>
      <line x1="70" y1="45" x2="150" y2="45" stroke="#F59E0B" strokeOpacity="0.8" strokeDasharray="5 5" className="pd-dash" />
      <polygon points="150,45 143,41 143,49" fill="#F59E0B" />
      <rect x="86" y="36" width="48" height="18" fill="#050507" stroke="#F59E0B" strokeOpacity="0.8" />
      <text x="110" y="48" textAnchor="middle" fontSize="7.5" fill="#F59E0B" letterSpacing="1" fontFamily="ui-monospace, monospace">SCAR MASK</text>
      <text x="110" y="82" textAnchor="middle" fontSize="8" fill="#67E8F9" letterSpacing="1.5" fontFamily="ui-monospace, monospace">0.0ms BLOCK · NO INFERENCE</text>
    </svg>
  );
}

function Slide5() {
  const cards: { n: string; title: string; body: string; foot: ReactNode; graphic: ReactNode }[] = [
    { n: "A", title: "Historical Forensic Scar", body: "A healed layer keeps a thin amber/cyan fracture line and an immune marker. The Neural Immune System remembers where it was hurt.", foot: <Tag tone="simulated" short />, graphic: <ScarGraphic /> },
    { n: "B", title: "Cross-Agent MCP Inoculation", body: "Agent-A is poisoned and quarantined. A second agent carrying the same trigger is refused from memory alone: a hash lookup, no new inference.", foot: <Tag tone="enforced" short />, graphic: <HandoffGraphic /> },
    { n: "C", title: "Tamper-Evident SHA-256 Merkle Receipts", body: "h_i = SHA256(event_i ‖ h_{i−1}). Recomputed in your browser; flip CRITICAL → LOW in one receipt and that node fails.", foot: <Tag tone="measured" short />, graphic: <ChainGraphic /> },
  ];
  return (
    <div className="flex h-full flex-col justify-center">
      <Eyebrow n="05">Defense-in-depth &amp; architectural rigor</Eyebrow>
      <H2>It remembers, it propagates, it proves.</H2>
      <div className="mt-[clamp(1rem,2.6vh,2.2rem)] grid grid-cols-1 gap-[clamp(8px,1vw,16px)] md:grid-cols-3">
        {cards.map((c, i) => (
          <article key={c.n} className="pd-glass pd-rise flex flex-col px-5 py-5" style={{ animationDelay: `${0.12 + i * 0.1}s` }}>
            <div className="mb-3 aspect-[220/90] w-full border border-white/10 bg-black/30">{c.graphic}</div>
            <div className="font-mono text-[clamp(9px,0.8vw,12px)] tracking-[0.22em] text-amber">PILLAR {c.n}</div>
            <h3 className="mt-1 font-swiss text-[clamp(1.05rem,1.7vw,1.9rem)] font-semibold leading-tight tracking-tight text-platinum">{c.title}</h3>
            <p className="mt-2 flex-1 font-swiss text-[clamp(0.78rem,1.05vw,1.2rem)] leading-snug text-platinum/75">{c.body}</p>
            <div className="mt-3">{c.foot}</div>
          </article>
        ))}
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2 font-mono text-[clamp(8px,0.75vw,11px)] tracking-[0.1em] text-platinum/45">
        <span className="uppercase tracking-[0.2em]">Truth in labelling</span>
        <Tag tone="enforced" short />
        <span>real allow/block at the app or MCP boundary</span>
        <Tag tone="measured" short />
        <span>computed from real bytes</span>
        <Tag tone="simulated" short />
        <span>synthetic 32-layer model, eBPF/MicroVM telemetry</span>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ slide 6 */

const SNIPPETS: { n: string; title: string; sub: string; code: string }[] = [
  { n: "1", title: "Hugging Face Hub scanner", sub: "inspect a repo before you download it", code: `curl -s localhost:8000/api/scan-hf \\\n  -H 'Content-Type: application/json' \\\n  -d '{"repo_id":"meta-llama/Llama-3.2-1B"}'` },
  { n: "2", title: "Cursor / Claude MCP firewall", sub: "scan the config, then guard tool calls", code: `curl -s -F file=@claude_desktop_config.json \\\n  -F target=mcp localhost:8000/api/scan-artifact\n# runtime: call /api/intercept from your tool-dispatch hook` },
  { n: "3", title: "CLI / SDK interception", sub: "ask before every tool call", code: `r = requests.post(API + "/api/intercept", json={"source_app": "Custom-Agent", "tool_name": "run_shell", "payload": cmd})\nif not r.json()["allowed"]:\n    raise PermissionError(r.json()["verdict"])` },
];

function Slide6() {
  return (
    <div className="flex h-full flex-col justify-center">
      <Eyebrow n="06">Developer &amp; enterprise adoption</Eyebrow>
      <H2>Three lines to start. Evidence for the audit.</H2>
      <div className="mt-[clamp(1rem,2.4vh,2rem)] grid grid-cols-1 gap-[clamp(8px,1vw,16px)] lg:grid-cols-[1.55fr_1fr]">
        <div className="space-y-[clamp(6px,0.9vh,12px)]">
          {SNIPPETS.map((s, i) => (
            <div key={s.n} className="pd-glass pd-rise px-4 py-3" style={{ animationDelay: `${0.1 + i * 0.1}s` }}>
              <div className="mb-1.5 flex items-baseline justify-between gap-3">
                <span className="font-swiss text-[clamp(0.9rem,1.3vw,1.45rem)] font-semibold text-platinum">
                  <span className="mr-2 font-mono text-amber">{s.n}</span>
                  {s.title}
                </span>
                <span className="font-mono text-[clamp(8px,0.72vw,11px)] uppercase tracking-[0.16em] text-platinum/45">{s.sub}</span>
              </div>
              <pre className="overflow-x-auto whitespace-pre bg-black/45 px-3 py-2 font-mono text-[clamp(9px,0.82vw,13px)] leading-relaxed text-cyanx/90">{s.code}</pre>
            </div>
          ))}
        </div>
        <aside className="pd-glass pd-rise flex flex-col px-5 py-5" style={{ animationDelay: ".3s" }}>
          <div className="font-mono text-[clamp(9px,0.8vw,12px)] uppercase tracking-[0.22em] text-amber">audit readiness</div>
          <h3 className="mt-1 font-swiss text-[clamp(1.05rem,1.7vw,1.9rem)] font-semibold leading-tight tracking-tight text-platinum">Cryptographic Quarantine Certificate</h3>
          <ul className="mt-2 space-y-1.5 font-swiss text-[clamp(0.78rem,1.05vw,1.2rem)] leading-snug text-platinum/75">
            <li>SHA-256 hash chain with a Merkle inclusion proof</li>
            <li>Layer entropy telemetry and steering parameters</li>
            <li>eBPF syscall block log (simulated, labelled)</li>
            <li>Issuer HMAC seal; the HTML re-verifies itself in the browser</li>
          </ul>
          <div className="mt-4 flex flex-wrap gap-2 font-mono text-[clamp(9px,0.8vw,12px)] tracking-[0.12em]">
            <span className="border border-white/20 px-2 py-1 text-platinum">SOC 2 · CC6.1 CC7.2 CC7.3</span>
            <span className="border border-white/20 px-2 py-1 text-platinum">ISO/IEC 42001 · cl. 8 9 10</span>
          </div>
          <p className="mt-3 font-mono text-[clamp(8px,0.72vw,11px)] leading-snug text-platinum/45">Informational control mapping and evidence of what the system observed and did. Not an audit opinion or a certification.</p>
        </aside>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ slide 7 */

function Slide7() {
  const [host, setHost] = useState("");
  const [fallbackPort, setFallbackPort] = useState("3000");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setFallbackPort(window.location.port || "3000");
    let saved: string | null = null;
    try {
      saved = window.localStorage.getItem("nl-judge-host"); // same key the hypervisor's QR dialog uses
    } catch {
      /* storage blocked */
    }
    setHost(saved ?? window.location.host);
  }, []);

  const url = buildJudgeUrl(host, fallbackPort);
  const qr = useMemo(() => {
    if (!url) return null;
    try {
      const q = makeQr(url);
      return { path: qrPath(q, 4), dim: q.size + 8 };
    } catch {
      return null;
    }
  }, [url]);
  const loop = url ? isLoopback(new URL(url).hostname) : false;

  const save = (v: string) => {
    setHost(v);
    try {
      window.localStorage.setItem("nl-judge-host", v);
    } catch {
      /* storage blocked */
    }
  };
  const copy = async () => {
    if (!url) return;
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="grid h-full grid-cols-1 items-center gap-[clamp(1rem,3vw,3rem)] lg:grid-cols-[1fr_1.15fr]">
      <div className="flex flex-col items-center lg:items-start">
        <Eyebrow n="07">Live stage demo &amp; judge red-team challenge</Eyebrow>
        <div className="pd-glass pd-rise p-[clamp(10px,1.2vw,18px)]" style={{ animationDelay: ".1s" }}>
          <div className="relative w-[min(22rem,42vh,70vw)] bg-[#F8FAFC]">
            {qr ? (
              <svg viewBox={`0 0 ${qr.dim} ${qr.dim}`} className="block h-auto w-full" shapeRendering="crispEdges" role="img" aria-label={`QR code for ${url}`}>
                <rect width={qr.dim} height={qr.dim} fill="#F8FAFC" />
                <path d={qr.path} fill="#050507" />
              </svg>
            ) : (
              <div className="flex aspect-square items-center justify-center p-4 text-center font-mono text-[11px] text-obsidian">Enter this computer&apos;s LAN address below</div>
            )}
          </div>
          <p className="mt-3 text-center font-swiss text-[clamp(0.95rem,1.4vw,1.5rem)] font-semibold text-platinum">Scan on your phone to attack NeuroLock live</p>
        </div>
        <label htmlFor="pd-host" className="mt-4 font-mono text-[clamp(8px,0.72vw,11px)] uppercase tracking-[0.2em] text-platinum/45">
          this computer&apos;s LAN address (phones cannot open localhost)
        </label>
        <div className="mt-1 flex w-[min(22rem,80vw)] gap-2">
          <input id="pd-host" value={host} onChange={(e) => save(e.target.value)} spellCheck={false} inputMode="url" autoCapitalize="off" autoCorrect="off" placeholder="192.168.1.20  or  192.168.1.20:3000" className="min-w-0 flex-1 border border-white/20 bg-black/50 px-2.5 py-1.5 font-mono text-[12px] text-platinum outline-none placeholder:text-platinum/30 focus:border-amber" />
          <button onClick={() => void copy()} disabled={!url} className="border border-white/20 px-2.5 font-mono text-[10px] uppercase tracking-[0.14em] text-platinum hover:border-amber hover:text-amber disabled:opacity-40">
            {copied ? "✓" : "copy"}
          </button>
        </div>
        <div className="mt-1 break-all font-mono text-[11px] tabular-nums text-cyanx">{url ?? "—"}</div>
        {loop && <div className="mt-1 max-w-[22rem] font-mono text-[10px] leading-snug text-amber">This link points at this computer only. Type the LAN IP above before judges scan.</div>}
      </div>

      <div className="flex flex-col items-center text-center lg:items-start lg:text-left">
        <h2 className="pd-rise font-swiss text-[clamp(2rem,5vw,5.2rem)] font-semibold leading-[0.98] tracking-[-0.035em] text-platinum" style={{ animationDelay: ".08s" }}>
          Break it.<br />
          <span className="text-amber">We dare you.</span>
        </h2>
        <ul className="pd-rise mt-5 space-y-2 font-swiss text-[clamp(0.9rem,1.35vw,1.5rem)] leading-snug text-platinum/75" style={{ animationDelay: ".18s" }}>
          <li>Pick an attack on your phone: sleeper trigger, MCP SQL exfiltration, pickle payload, or write your own.</li>
          <li>Watch the Monolith fracture, the kernel block, the scar form.</li>
          <li>Keep the SHA-256 receipt, and verify it yourself.</li>
        </ul>
        <Link href="/" className="pd-cta pd-rise mt-[clamp(1.4rem,4vh,3rem)] inline-flex items-center gap-3 border border-amber bg-amber/10 px-[clamp(1.2rem,2.4vw,2.6rem)] py-[clamp(0.9rem,1.8vh,1.4rem)] font-mono text-[clamp(0.85rem,1.4vw,1.5rem)] font-semibold uppercase tracking-[0.2em] text-amber transition-colors hover:bg-amber/25" style={{ animationDelay: ".3s" }}>
          [ ENTER LIVE HYPERVISOR → ]
        </Link>
        <div className="pd-rise mt-4 font-mono text-[clamp(8px,0.75vw,11px)] tracking-[0.14em] text-platinum/40" style={{ animationDelay: ".4s" }}>
          in the hypervisor: ⌘/Ctrl K command palette · 1–4 stations · Space demo · R reset between judges
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ deck */

const SLIDES = [Slide1, Slide2, Slide3, Slide4, Slide5, Slide6, Slide7];

const isTyping = (t: EventTarget | null): boolean => {
  const el = t as HTMLElement | null;
  if (!el || !el.tagName) return false;
  return el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable;
};

export default function PitchPage() {
  const [i, setI] = useState(0);
  const [dir, setDir] = useState(1);
  const [notes, setNotes] = useState(false);
  const iRef = useRef(0);
  iRef.current = i;

  const go = useCallback((n: number) => {
    const next = Math.max(0, Math.min(TOTAL - 1, n));
    if (next === iRef.current) return;
    setDir(next > iRef.current ? 1 : -1);
    setI(next);
  }, []);

  // deep link: /pitch#4
  useEffect(() => {
    const n = Number.parseInt(window.location.hash.replace("#", ""), 10);
    if (n >= 1 && n <= TOTAL) setI(n - 1);
  }, []);
  useEffect(() => {
    window.history.replaceState(null, "", `#${i + 1}`);
  }, [i]);

  const toggleFullscreen = useCallback(() => {
    const el = document.documentElement;
    if (document.fullscreenElement) void document.exitFullscreen();
    else if (el.requestFullscreen) void el.requestFullscreen().catch(() => undefined);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || isTyping(e.target)) return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      const k = e.key;
      if (k === "ArrowRight" || k === "PageDown" || (k === " " && tag !== "BUTTON" && tag !== "A")) {
        e.preventDefault();
        go(iRef.current + 1);
      } else if (k === "ArrowLeft" || k === "PageUp") {
        e.preventDefault();
        go(iRef.current - 1);
      } else if (k.length === 1 && k >= "1" && k <= "7") {
        go(Number(k) - 1);
      } else if (k === "Home") go(0);
      else if (k === "End") go(TOTAL - 1);
      else if (k.toLowerCase() === "p") setNotes((v) => !v);
      else if (k.toLowerCase() === "f") toggleFullscreen();
      else if (k === "Escape") setNotes(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [go, toggleFullscreen]);

  // touch swipe for tablets
  useEffect(() => {
    let x0: number | null = null;
    const down = (e: TouchEvent) => {
      x0 = isTyping(e.target) ? null : e.touches[0].clientX;
    };
    const up = (e: TouchEvent) => {
      if (x0 === null) return;
      const dx = e.changedTouches[0].clientX - x0;
      if (Math.abs(dx) > 70) go(iRef.current + (dx < 0 ? 1 : -1));
      x0 = null;
    };
    window.addEventListener("touchstart", down, { passive: true });
    window.addEventListener("touchend", up, { passive: true });
    return () => {
      window.removeEventListener("touchstart", down);
      window.removeEventListener("touchend", up);
    };
  }, [go]);

  const Slide = SLIDES[i];

  return (
    <div className="pd-root fixed inset-0 h-[100dvh] w-screen overflow-hidden bg-obsidian font-swiss text-platinum">
      <style>{CSS}</style>

      {/* atmosphere */}
      <div className="pd-grid pointer-events-none absolute inset-0" aria-hidden />
      <div className="pointer-events-none absolute inset-0" style={{ background: "radial-gradient(ellipse at 78% 18%, rgba(245,158,11,0.10), transparent 55%), radial-gradient(ellipse at 12% 90%, rgba(103,232,249,0.06), transparent 50%)" }} aria-hidden />
      <div className="pointer-events-none absolute inset-0" style={{ background: "radial-gradient(ellipse at center, transparent 50%, rgba(0,0,0,0.7) 100%)" }} aria-hidden />

      {/* progress */}
      <div className="absolute inset-x-0 top-0 z-30 h-[3px] bg-white/10" role="progressbar" aria-valuemin={1} aria-valuemax={TOTAL} aria-valuenow={i + 1} aria-label="Slide progress">
        <div className="h-full bg-gradient-to-r from-amber to-amber/60 transition-[width] duration-500 ease-out" style={{ width: `${((i + 1) / TOTAL) * 100}%` }} />
      </div>

      {/* masthead */}
      <header className="absolute inset-x-0 top-0 z-20 flex items-center justify-between px-[clamp(1.2rem,3.4vw,3.6rem)] pt-[clamp(0.9rem,2vh,1.6rem)] font-mono text-[clamp(9px,0.85vw,12px)] uppercase tracking-[0.3em] text-platinum/50">
        <span className="font-semibold tracking-[0.4em] text-platinum">NEUROLOCK</span>
        <span className="tabular-nums">
          {String(i + 1).padStart(2, "0")} / {String(TOTAL).padStart(2, "0")} · {TITLES[i]}
        </span>
      </header>

      {/* stage: only the current slide is mounted */}
      <main className="absolute inset-0 z-10 px-[clamp(1.2rem,4.2vw,5rem)] pb-[clamp(4.5rem,9vh,6.5rem)] pt-[clamp(3rem,8vh,5.5rem)]">
        <section key={i} className="pd-slide h-full" style={{ "--dx": dir } as CSSProperties} role="group" aria-roledescription="slide" aria-label={`${i + 1} of ${TOTAL}: ${TITLES[i]}`}>
          <Slide />
        </section>
      </main>

      <div className="sr-only" aria-live="polite">{`Slide ${i + 1} of ${TOTAL}: ${TITLES[i]}`}</div>

      {/* controls */}
      <footer className="absolute inset-x-0 bottom-0 z-40 flex items-end justify-between px-[clamp(1.2rem,3.4vw,3.6rem)] pb-[clamp(0.7rem,1.6vh,1.3rem)]">
        <button onClick={() => setNotes((v) => !v)} aria-expanded={notes} aria-controls="pd-notes" className={`border px-3 py-1.5 font-mono text-[clamp(9px,0.85vw,12px)] uppercase tracking-[0.2em] transition-colors ${notes ? "border-amber text-amber" : "border-white/20 text-platinum/65 hover:border-amber hover:text-amber"}`}>
          [ P ] speaker notes
        </button>
        <nav className="flex items-center gap-1.5" aria-label="Slide navigation">
          <button onClick={() => go(i - 1)} disabled={i === 0} className="px-2 font-mono text-[14px] text-platinum/60 hover:text-amber disabled:opacity-25" aria-label="Previous slide">
            ←
          </button>
          {Array.from({ length: TOTAL }, (_, n) => (
            <button key={n} onClick={() => go(n)} aria-label={`Go to slide ${n + 1}: ${TITLES[n]}`} aria-current={n === i} className={`h-6 min-w-6 border px-1 font-mono text-[10px] tabular-nums transition-colors ${n === i ? "border-amber bg-amber/15 text-amber" : "border-white/15 text-platinum/45 hover:border-platinum/50 hover:text-platinum"}`}>
              {n + 1}
            </button>
          ))}
          <button onClick={() => go(i + 1)} disabled={i === TOTAL - 1} className="px-2 font-mono text-[14px] text-platinum/60 hover:text-amber disabled:opacity-25" aria-label="Next slide">
            →
          </button>
          <button onClick={toggleFullscreen} className="ml-2 hidden border border-white/15 px-2 py-0.5 font-mono text-[10px] uppercase tracking-[0.16em] text-platinum/50 hover:border-amber hover:text-amber sm:block" title="Toggle fullscreen (F)">
            F
          </button>
        </nav>
      </footer>

      {/* speaker notes drawer */}
      <section style={{display:"none"}} id="pd-notes" aria-label="Speaker notes" aria-hidden={!notes} className={`pd-glass absolute inset-x-0 bottom-0 z-30 px-[clamp(1.2rem,4.2vw,5rem)] pb-[clamp(3.6rem,7vh,5rem)] pt-5 transition-transform duration-500 ease-[cubic-bezier(.16,1,.3,1)] ${notes ? "translate-y-0" : "pointer-events-none translate-y-full"}`}>
        <div className="mb-2 flex items-center gap-3 font-mono text-[clamp(9px,0.85vw,12px)] uppercase tracking-[0.26em] text-amber">
          speaker notes · slide {i + 1}
          <span className="text-platinum/40">{TITLES[i]}</span>
        </div>
        <ul className="max-w-[70rem] space-y-1.5 font-swiss text-[clamp(0.85rem,1.25vw,1.4rem)] leading-snug text-platinum/90">
          {NOTES[i].map((n) => (
            <li key={n} className="flex gap-3">
              <span className="mt-[0.55em] h-1.5 w-1.5 shrink-0 bg-amber" />
              {n}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
