"use client";

import { SEVERITY_COLOR } from "@/lib/explain";
import type { HfReport } from "@/lib/types";
import { Boundary } from "../ui";

const fmtBytes = (n: number) => (n >= 1e9 ? `${(n / 1e9).toFixed(2)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(0)} MB` : `${(n / 1e3).toFixed(0)} KB`);
const fmtN = (n?: number | null) => (n === null || n === undefined ? "n/a" : n >= 1e9 ? `${(n / 1e9).toFixed(2)}B` : n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n.toLocaleString());

function Cell({ k, v }: { k: string; v: string | number | null | undefined }) {
  return (
    <div className="glass-inner px-2 py-1">
      <div className="font-mono text-[8.5px] uppercase tracking-[0.18em] text-platinum/40">{k}</div>
      <div className="truncate font-mono text-[11.5px] text-platinum">{v ?? "n/a"}</div>
    </div>
  );
}

/** Result panel for a live Hugging Face Hub inspection. */
export function HfResult({ r }: { r: HfReport }) {
  const tone = r.banner.level === "critical" ? "#EF4444" : r.banner.level === "warn" ? "#F59E0B" : "#67E8F9";
  const a = r.architecture;
  const total = Math.max(1, r.files.bytes_safetensors + r.files.bytes_pickle);
  const maxRisk = Math.max(0.0001, ...r.prisms.map((p) => p.risk));
  return (
    <div className="space-y-2">
      <div className="rounded-sm border px-3 py-2" style={{ borderColor: tone, background: `${tone}14` }}>
        <div className="font-mono text-[11px] font-semibold uppercase tracking-[0.18em]" style={{ color: tone }}>
          {r.banner.headline}
        </div>
        <div className="mt-0.5 font-swiss text-[12px] text-platinum/80">{r.banner.detail}</div>
      </div>
      <div className="flex flex-wrap items-center gap-2 font-mono text-[9.5px] text-platinum/55">
        <a href={r.url} target="_blank" rel="noreferrer noopener" className="text-cyanx underline-offset-2 hover:underline">
          {r.repo_id}
        </a>
        <span className={`rounded-sm border px-1.5 py-0.5 uppercase ${r.source === "live" ? "border-cyanx/50 text-cyanx" : "border-amber/60 text-amber"}`}>
          {r.source === "live" ? "live from hub" : "offline snapshot"}
        </span>
        <Boundary kind="measured" compact />
        <span>risk {r.risk_score}/100</span>
        {r.downloads ? <span>{fmtN(r.downloads)} downloads</span> : null}
      </div>
      {r.note && <div className="font-mono text-[9.5px] text-amber">{r.note}</div>}

      <div className="grid grid-cols-3 gap-1.5">
        <Cell k="layers" v={a.num_hidden_layers} />
        <Cell k="hidden size" v={a.hidden_size} />
        <Cell k="heads" v={a.num_attention_heads} />
        <Cell k="vocab" v={fmtN(a.vocab_size)} />
        <Cell k="params" v={a.total_parameters ? fmtN(a.total_parameters) : a.estimated_parameters ? `≈ ${fmtN(a.estimated_parameters)}` : "n/a"} />
        <Cell k="type" v={a.model_type} />
      </div>

      <div>
        <div className="mb-1 flex justify-between font-mono text-[9px] uppercase tracking-[0.18em] text-platinum/45">
          <span>weight formats</span>
          <span>{r.files.count} files · {fmtBytes(r.files.total_bytes)}</span>
        </div>
        <div className="flex h-2 overflow-hidden rounded-sm bg-platinum/10">
          <div style={{ width: `${(r.files.bytes_safetensors / total) * 100}%`, background: "#67E8F9" }} title="safetensors (safe)" />
          <div style={{ width: `${(r.files.bytes_pickle / total) * 100}%`, background: "#EF4444" }} title="pickle (.bin/.pt) legacy" />
        </div>
        <div className="mt-1 font-mono text-[9.5px] text-platinum/55">
          <span className="text-cyanx">{r.files.safetensors.length} safetensors</span> · <span className={r.files.pickle.length ? "text-crimson" : ""}>{r.files.pickle.length} pickle</span> · {r.files.gguf.length} gguf ·{" "}
          <span className={r.files.code.length ? "text-amber" : ""}>{r.files.code.length} .py</span> · <span className={r.files.executables.length ? "text-crimson" : ""}>{r.files.executables.length} executables</span>
        </div>
      </div>

      <div>
        <div className="mb-1 flex justify-between font-mono text-[9px] uppercase tracking-[0.18em] text-platinum/45">
          <span>structural risk across the 32 prisms</span>
          <span>
            H(params) {r.param_entropy_bits.toFixed(2)} / {r.max_entropy_bits.toFixed(2)} bits
          </span>
        </div>
        <svg viewBox="0 0 128 34" preserveAspectRatio="none" className="h-10 w-full" aria-label="per-prism structural risk">
          {r.prisms.map((p) => {
            const h = Math.max(1.5, (p.risk / maxRisk) * 30);
            return (
              <rect key={p.i} x={p.i * 4 + 0.5} y={32 - h} width={3} height={h} fill={p.risk >= 0.6 ? "#EF4444" : p.risk >= 0.25 ? "#F59E0B" : "#67E8F9"} opacity={0.9}>
                <title>{`prism ${p.i} (model layer ${p.model_layer ?? "n/a"}): risk ${p.risk}, params ${(p.params_share * 100).toFixed(2)}%`}</title>
              </rect>
            );
          })}
        </svg>
        <div className="font-swiss text-[10.5px] text-platinum/50">
          Each bar is one Monolith prism. Risk comes from which shard files hold that layer (pickle vs safetensors) and from remote-code hooks. Entropy is Shannon entropy of the parameter-mass distribution across layers, estimated from the real config.
        </div>
      </div>

      {r.findings.length === 0 && <div className="font-mono text-[11px] text-cyanx">No findings.</div>}
      {r.findings.map((f, i) => (
        <div key={`${f.id}-${i}`} className="border-l-2 pl-2" style={{ borderColor: SEVERITY_COLOR[f.severity] }}>
          <div className="flex items-center gap-2 font-mono text-[10px]">
            <span className="rounded-sm px-1 text-[8.5px] font-bold uppercase text-obsidian" style={{ background: SEVERITY_COLOR[f.severity] }}>
              {f.severity}
            </span>
            <span className="text-platinum/90">{f.title}</span>
            <span className="ml-auto text-platinum/35">{f.id}</span>
          </div>
          <div className="font-swiss text-[11px] leading-snug text-platinum/65">{f.detail}</div>
          {f.evidence && <div className="truncate font-mono text-[9.5px] text-amber/80">▸ {f.evidence}</div>}
        </div>
      ))}
    </div>
  );
}
