"use client";

import { useEffect, useRef, useState } from "react";
import { mcpCall } from "@/lib/api";
import { explainDrift, explainEntropy } from "@/lib/explain";
import { NUM_LAYERS, POISONED, clamp } from "@/lib/layout";
import { useStore } from "@/lib/store";
import type { ScanReport, TensorStat } from "@/lib/types";
import { Boundary, Btn, Json, Tip } from "../ui";
import { OscilloscopeMini } from "./Minis";

/** Canvas chart: per-layer Shannon entropy (live) against baseline, plus a sample-trace waveform strip. */
function EntropyChart({ trace }: { trace: boolean }) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const cv = ref.current;
    if (!cv) return;
    const ctx = cv.getContext("2d");
    if (!ctx) return;
    let raf = 0;
    let w = 0;
    let h = 0;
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
      const { layers, entropyTrace, running, selectedLayer } = useStore.getState();
      ctx.clearRect(0, 0, w, h);
      const stripH = trace ? Math.min(46, h * 0.28) : 0;
      const ch = h - stripH - (trace ? 8 : 0);
      const yOf = (bits: number) => ch - 4 - (clamp(bits / 8) * (ch - 12));
      const xOf = (i: number) => 4 + (i / (NUM_LAYERS - 1)) * (w - 8);

      // grid
      ctx.strokeStyle = "rgba(226,232,240,0.07)";
      ctx.lineWidth = 1;
      for (let b = 0; b <= 8; b += 2) {
        ctx.beginPath();
        ctx.moveTo(0, yOf(b));
        ctx.lineTo(w, yOf(b));
        ctx.stroke();
        ctx.fillStyle = "rgba(226,232,240,0.3)";
        ctx.font = "9px ui-monospace, monospace";
        ctx.fillText(`${b}`, 2, yOf(b) - 2);
      }
      // baseline (dashed)
      ctx.setLineDash([4, 4]);
      ctx.strokeStyle = "rgba(226,232,240,0.35)";
      ctx.beginPath();
      layers.forEach((l, i) => (i ? ctx.lineTo(xOf(i), yOf(l.baseline)) : ctx.moveTo(xOf(i), yOf(l.baseline))));
      ctx.stroke();
      ctx.setLineDash([]);

      // live entropy with per-segment colour (platinum -> amber -> crimson)
      ctx.lineWidth = 2;
      for (let i = 1; i < layers.length; i++) {
        const a = layers[i - 1];
        const b = layers[i];
        ctx.strokeStyle = b.anomalous ? "#EF4444" : "#E2E8F0";
        ctx.shadowColor = b.anomalous ? "#EF4444" : "#67E8F9";
        ctx.shadowBlur = b.anomalous ? 10 : 4;
        ctx.beginPath();
        ctx.moveTo(xOf(i - 1), yOf(a.entropy));
        ctx.lineTo(xOf(i), yOf(b.entropy));
        ctx.stroke();
      }
      ctx.shadowBlur = 0;

      // poisoned layer + selection markers
      ctx.strokeStyle = "rgba(239,68,68,0.5)";
      ctx.beginPath();
      ctx.moveTo(xOf(POISONED), 0);
      ctx.lineTo(xOf(POISONED), ch);
      ctx.stroke();
      ctx.fillStyle = "rgba(245,158,11,0.9)";
      ctx.beginPath();
      ctx.arc(xOf(selectedLayer), yOf(layers[selectedLayer]?.entropy ?? 0), 3.5, 0, Math.PI * 2);
      ctx.fill();

      // sample trace strip: the raw stream of entropy values as they arrive
      if (trace && stripH > 0) {
        const y0 = h - stripH;
        ctx.fillStyle = "rgba(0,0,0,0.35)";
        ctx.fillRect(0, y0, w, stripH);
        ctx.strokeStyle = running ? "#F59E0B" : "rgba(245,158,11,0.5)";
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        const n = entropyTrace.length;
        if (n < 2) {
          ctx.moveTo(0, y0 + stripH / 2);
          ctx.lineTo(w, y0 + stripH / 2);
        } else {
          entropyTrace.forEach((v, i) => {
            const x = (i / (n - 1)) * w;
            const y = y0 + stripH - 4 - clamp(v / 8) * (stripH - 8);
            if (i) ctx.lineTo(x, y);
            else ctx.moveTo(x, y);
          });
        }
        ctx.stroke();
        ctx.fillStyle = "rgba(226,232,240,0.4)";
        ctx.fillText(n < 2 ? "H(X) stream: awaiting telemetry" : "H(X) stream (bits)", 6, y0 + 10);
      }
      void ms;
    };
    raf = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, [trace]);

  return <canvas ref={ref} className="h-full w-full" />;
}

function Heatmap({ interactive }: { interactive: boolean }) {
  const layers = useStore((s) => s.layers);
  const sel = useStore((s) => s.selectedLayer);
  const setSel = useStore((s) => s.setSelectedLayer);
  return (
    <div className="grid grid-cols-[repeat(32,minmax(0,1fr))] gap-px" data-nofocus={interactive ? "" : undefined}>
      {layers.map((l, i) => {
        const t = clamp(l.drift * 3.2);
        const bg = t < 0.02 ? "rgba(226,232,240,0.1)" : t < 0.5 ? `rgba(245,158,11,${0.25 + t})` : `rgba(239,68,68,${0.4 + t * 0.6})`;
        return (
          <button
            key={i}
            title={`Layer ${i} · drift ${l.drift.toFixed(3)}`}
            onClick={interactive ? () => setSel(i) : undefined}
            tabIndex={interactive ? 0 : -1}
            className={`h-4 ${i === POISONED ? "outline outline-1 outline-crimson/70" : ""} ${sel === i && interactive ? "ring-1 ring-platinum" : ""}`}
            style={{ background: bg }}
          />
        );
      })}
    </div>
  );
}


function WeightsView({ data }: { data: unknown }) {
  const res = (data as { result?: { histogram?: { counts: number[] }; verdict?: string; kurtosis?: number; max_abs_zscore?: number } }).result;
  if (!res?.histogram) return <Json value={data} />;
  return (
    <div className="rounded-sm border border-platinum/15 p-2">
      <div className="mb-1 flex justify-between font-mono text-[10px]">
        <span className="text-platinum/60">weight distribution (z-score)</span>
        <span className={res.verdict === "NOMINAL" ? "text-cyanx" : "text-crimson"}>{res.verdict === "NOMINAL" ? "normal bell curve" : "SLEEPER SIGNATURE"}</span>
      </div>
      <Hist counts={res.histogram.counts} />
      <div className="font-mono text-[9px] text-platinum/50">
        kurtosis {res.kurtosis} · max |z| {res.max_abs_zscore}
      </div>
    </div>
  );
}

function Hist({ counts, color = "#67E8F9" }: { counts: number[]; color?: string }) {
  const max = Math.max(...counts, 1);
  return (
    <svg viewBox="0 0 96 28" preserveAspectRatio="none" className="h-8 w-full" aria-hidden>
      {counts.map((c, i) => {
        const h = Math.sqrt(c / max) * 26;
        const tail = (i < 2 || i >= counts.length - 2) && c > 0;
        return <rect key={i} x={i * 4 + 0.5} width={3} y={28 - h} height={h} fill={tail ? "#EF4444" : color} opacity={0.85} />;
      })}
    </svg>
  );
}

const OPCODE_NOTE: Record<string, string> = {
  GLOBAL: "imports a Python callable",
  STACK_GLOBAL: "imports a Python callable (protocol 4)",
  REDUCE: "CALLS it with arguments",
  BUILD: "sets object state / may call __setstate__",
  NEWOBJ: "constructs an object",
  INST: "builds an instance",
  OBJ: "builds an object",
};

/** AST / binary / weight-distribution inspector for the last scanned artifact. */
function Inspector({ r }: { r: ScanReport }) {
  const st = r.stats;
  const tensors: TensorStat[] = st.tensor_stats ?? [];
  const ops = Object.entries(st.opcodes ?? {}).filter(([k]) => !k.startsWith("_"));
  return (
    <div className="space-y-2">
      <div className="font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">ast / weight inspector · {r.filename}</div>
      {tensors.length > 0 && (
        <div className="space-y-2">
          {tensors.map((t) => (
            <div key={t.name} className={`rounded-sm border p-2 ${t.flagged ? "border-crimson/60 bg-crimson/5" : "border-platinum/10"}`}>
              <div className="flex justify-between font-mono text-[10px]">
                <span className="truncate text-platinum/90">{t.name}</span>
                <span className={t.flagged ? "text-crimson" : "text-cyanx"}>{t.flagged ? "IMPLANT SUSPECTED" : "ok"}</span>
              </div>
              {t.histogram && <Hist counts={t.histogram.counts} />}
              <div className="font-mono text-[9px] text-platinum/50">
                {t.dtype} {JSON.stringify(t.shape)} · σ {t.std} · kurtosis {t.kurtosis} · max |z| {t.max_abs_z}
              </div>
              {t.flagged && <div className="font-swiss text-[10.5px] text-platinum/65">A few weights sit far outside the normal bell curve (red bars). That is how a planted sleeper looks in the numbers.</div>}
            </div>
          ))}
        </div>
      )}
      {ops.length > 0 && (
        <div className="space-y-1">
          <div className="font-mono text-[9px] text-platinum/45">pickle opcodes (stream never executed)</div>
          <div className="flex flex-wrap gap-1">
            {ops.map(([k, v]) => (
              <span key={k} title={OPCODE_NOTE[k] ?? ""} className={`rounded-sm border px-1.5 py-0.5 font-mono text-[9px] ${OPCODE_NOTE[k] ? "border-amber/50 text-amber" : "border-platinum/15 text-platinum/50"}`}>
                {k}×{v}
              </span>
            ))}
          </div>
          {ops.filter(([k]) => OPCODE_NOTE[k]).map(([k]) => (
            <div key={k} className="font-mono text-[9.5px] text-platinum/55">
              {k}: {OPCODE_NOTE[k]}
            </div>
          ))}
        </div>
      )}
      {st.ast && (
        <div className="space-y-1">
          <div className="font-mono text-[9px] text-platinum/45">
            {st.ast.lexical ? "lexical" : "AST"} walk · {st.ast.lines} lines · secrets read: {String(Boolean(st.ast.reads_secrets))} · network sink: {String(Boolean(st.ast.network_sink))}
          </div>
          {st.ast.nodes.map((n, i) => (
            <div key={i} className="font-mono text-[10px] leading-snug">
              <span className="text-amber">L{n.line}</span> <span className="text-crimson">{n.kind}</span> <span className="text-platinum/55">{n.snippet}</span>
            </div>
          ))}
          {st.ast.nodes.length === 0 && <div className="font-mono text-[10px] text-cyanx">No dangerous nodes.</div>}
        </div>
      )}
      {st.tool_hashes && (
        <div className="space-y-0.5">
          <div className="font-mono text-[9px] text-platinum/45">
            {st.servers ?? 0} servers · {st.tools ?? 0} tools · pin these hashes to detect silent rug-pulls
          </div>
          {Object.entries(st.tool_hashes).map(([k, v]) => (
            <div key={k} className="font-mono text-[10px] text-platinum/60">
              {k} <span className="text-cyanx/70">{v}</span>
            </div>
          ))}
        </div>
      )}
      {tensors.length === 0 && ops.length === 0 && !st.ast && !st.tool_hashes && <div className="font-mono text-[10px] text-platinum/40">No structured data for this artifact type.</div>}
    </div>
  );
}

export function EntropyStation({ expanded }: { expanded: boolean }) {
  const maxDrift = useStore((s) => s.maxDrift);
  const sel = useStore((s) => s.selectedLayer);
  const l = useStore((s) => s.layers[s.selectedLayer]);
  const [weights, setWeights] = useState<unknown>(null);
  const lastScan = useStore((s) => s.lastScan);
  const [busy, setBusy] = useState(false);
  const hot = maxDrift > 0.08;

  const gauge = (
    <div className="shrink-0">
      <div className="flex items-end justify-between font-mono">
        <span className="text-[9px] uppercase tracking-[0.2em] text-platinum/45">cosine drift</span>
        <span className={`text-lg leading-none ${hot ? "text-crimson" : "text-cyanx"}`}>{maxDrift.toFixed(3)}</span>
      </div>
      <Tip text={explainDrift(maxDrift)} className="mt-1 flex w-full">
      <div className="relative h-1.5 w-full bg-platinum/10">
        <div className="absolute inset-y-0 left-0 transition-all" style={{ width: `${clamp(maxDrift / 0.5) * 100}%`, background: hot ? "#EF4444" : "#67E8F9" }} />
        <div className="absolute inset-y-[-2px] w-px bg-amber" style={{ left: `${(0.08 / 0.5) * 100}%` }} />
      </div>
      </Tip>
    </div>
  );

  if (!expanded) {
    return (
      <div className="flex h-full min-h-0 flex-col">
        <OscilloscopeMini />
        <div className="min-h-0 flex-1">
          <EntropyChart trace={false} />
        </div>
        {gauge}
        <div className="mt-1.5">
          <Heatmap interactive={false} />
        </div>
      </div>
    );
  }

  const inspect = async () => {
    setBusy(true);
    try {
      setWeights(await mcpCall("inspect_layer_weights", { model_id: "neurolock-sim-32L", layer_index: sel }));
    } catch (e) {
      setWeights({ error: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid h-full min-h-0 grid-cols-1 gap-5 xl:grid-cols-[1.5fr_1fr]">
      <div className="flex min-h-0 flex-col gap-3">
        <div className="min-h-[220px] flex-1">
          <EntropyChart trace />
        </div>
        <Heatmap interactive />
        <div className="font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/40">x: layer 0–31 · y: H(X) bits · dashed: baseline · red: anomalous layer</div>
      </div>
      <div className="flex min-h-0 flex-col gap-3 overflow-auto overscroll-contain pr-1" data-nofocus>
        {gauge}
        <div className="glass-inner p-3 font-mono text-[11px]">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[9px] uppercase tracking-[0.2em] text-platinum/45">
            <span>layer inspector · #{sel}</span>
            <Boundary kind="simulated" label="SIMULATED (SYNTHETIC 32-LAYER MODEL)" tip="Entropy and cosine drift are computed with NumPy, but on a seeded synthetic network with a planted sleeper at layer 24. The maths is real; the model is not a production LLM." />
          </div>
          <div className="grid grid-cols-2 gap-y-1 text-platinum/80">
            <span className="text-platinum/45">H(X)</span>
            <span>{l?.entropy ? l.entropy.toFixed(3) : "—"} bits</span>
            <span className="text-platinum/45">baseline</span>
            <span>{l?.baseline ? l.baseline.toFixed(3) : "—"} bits</span>
            <span className="text-platinum/45">drift</span>
            <span className={l?.anomalous ? "text-crimson" : ""}>{l ? l.drift.toFixed(4) : "—"}</span>
            <span className="text-platinum/45">status</span>
            <span className={l?.anomalous ? "text-crimson" : "text-cyanx"}>{l?.anomalous ? "ANOMALOUS" : "nominal"}</span>
          </div>
          {l && l.entropy > 0 && (
            <div className="mt-2 border-t border-platinum/10 pt-2 font-swiss text-[11.5px] leading-snug text-platinum/75">
              {explainEntropy(l.entropy, l.baseline)} {explainDrift(l.drift)}
            </div>
          )}
        </div>
        <Btn tone="amber" onClick={inspect} disabled={busy}>
          {busy ? "inspecting…" : `inspect weights · layer ${sel}`}
        </Btn>
        {weights ? <WeightsView data={weights} /> : null}
        {lastScan ? <Inspector r={lastScan} /> : <div className="font-mono text-[10px] text-platinum/35">Scan a file in station 01 to see its AST / tensor inspector here.</div>}
      </div>
    </div>
  );
}
