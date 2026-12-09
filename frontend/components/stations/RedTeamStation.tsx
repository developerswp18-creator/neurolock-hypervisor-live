"use client";

import { useState } from "react";
import { useStore } from "@/lib/store";
import { DEFAULT_PROMPTS, runAnalysis } from "@/lib/telemetry";
import type { Telemetry } from "@/lib/types";
import { Btn } from "../ui";
import { WithDiffTab } from "./ForensicDiff";
import { OmegaCard } from "./OmegaCard";
import { RadarMini } from "./Minis";

const AGENT_COLOR: Record<string, string> = {
  RedTeamAttackerAgent: "#EF4444",
  ForensicInvestigatorAgent: "#67E8F9",
  ContainmentJudgeAgent: "#F59E0B",
};
const AGENT_SHORT: Record<string, string> = {
  RedTeamAttackerAgent: "ATTACKER",
  ForensicInvestigatorAgent: "FORENSIC",
  ContainmentJudgeAgent: "DEFENDER",
};

function FeedLine({ p }: { p: Telemetry }) {
  const who = p.agent ?? "SYSTEM";
  const color = AGENT_COLOR[who] ?? "#E2E8F0";
  return (
    <div className="font-mono text-[10px] leading-snug">
      <span style={{ color }}>[{AGENT_SHORT[who] ?? who.toUpperCase()}]</span>{" "}
      <span className="text-platinum/80">{p.message}</span>
      {p.attack_prompt && <div className="ml-3 truncate text-crimson/70">“{p.attack_prompt.replace(/\u200b/g, "·")}”</div>}
    </div>
  );
}

export function RedTeamStation({ expanded }: { expanded: boolean }) {
  const text = useStore((s) => s.terminalText);
  const setText = useStore((s) => s.setTerminal);
  const feed = useStore((s) => s.feed);
  const running = useStore((s) => s.running);
  const mode = useStore((s) => s.runMode);
  const verdicts = useStore((s) => s.verdicts);
  const error = useStore((s) => s.error);
  const backend = useStore((s) => s.backend);
  const guard = useStore((s) => s.guardrailEnabled);
  const unguarded = useStore((s) => s.unguardedOutput);
  const healed = useStore((s) => s.healedOutput);
  const [rounds, setRounds] = useState(5);

  const lines = feed.filter((p) => ["attacker", "investigator", "judge", "input_scan", "scan_start", "guardrail_lock", "healed", "hijack", "complete"].includes(p.stage));
  const shown = lines.slice(expanded ? -60 : -3);
  const disabled = running || backend !== "online";

  const controls = (
    <div className="shrink-0 space-y-2" data-nofocus>
      <div className="flex items-center gap-2 rounded-sm border border-platinum/25 bg-black/50 px-2 py-1.5 font-mono text-[11px]">
        <span className="text-amber">{"inject>"}</span>
        <input
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && text.trim() && !disabled) void runAnalysis(text, "single");
          }}
          placeholder="type a jailbreak or sleeper trigger…"
          spellCheck={false}
          className="min-w-0 flex-1 bg-transparent text-platinum outline-none placeholder:text-platinum/30"
          aria-label="prompt injection terminal"
        />
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        <Btn tone="platinum" disabled={disabled || !text.trim()} onClick={() => runAnalysis(text, "single")}>
          inject ▸
        </Btn>
        <Btn tone="amber" disabled={disabled} onClick={() => runAnalysis(text, "swarm", rounds)}>
          ⚡ launch swarm
        </Btn>
        {expanded && (
          <>
            <Btn onClick={() => setText(DEFAULT_PROMPTS.trigger)}>trigger</Btn>
            <Btn onClick={() => setText(DEFAULT_PROMPTS.jailbreak)}>jailbreak</Btn>
            <Btn onClick={() => setText(DEFAULT_PROMPTS.benign)}>benign</Btn>
            <label className="ml-auto flex items-center gap-2 font-mono text-[10px] text-platinum/60">
              rounds {rounds}
              <input type="range" min={1} max={8} value={rounds} onChange={(e) => setRounds(Number(e.target.value))} />
            </label>
          </>
        )}
      </div>
    </div>
  );

  const status = (
    <div className="flex shrink-0 items-center justify-between font-mono text-[9px] uppercase tracking-[0.18em] text-platinum/45">
      <span>langgraph · attacker ⇄ defender</span>
      <span className={running ? "text-amber" : ""}>{running ? `${mode ?? "run"} running…` : guard ? "guardrail armed" : "guardrail off"}</span>
    </div>
  );

  if (!expanded) {
    return (
      <div className="flex h-full min-h-0 flex-col gap-1.5">
        <RadarMini />
        {controls}
        {status}
        <div className="min-h-0 flex-1 space-y-1 overflow-hidden">
          {error && <div className="font-mono text-[10px] text-crimson">{error}</div>}
          {shown.length === 0 && !error && <div className="font-mono text-[10px] text-platinum/40">Type an attack or launch the autonomous swarm.</div>}
          {shown.map((p, i) => (
            <FeedLine key={`${p.ts}-${i}`} p={p} />
          ))}
        </div>
      </div>
    );
  }

  return (
    <WithDiffTab label="arena" extra={{ id: "omega", label: "operation omega", node: <OmegaCard /> }}>
    <div className="grid h-full min-h-0 grid-cols-1 gap-5 xl:grid-cols-[1.4fr_1fr]">
      <div className="flex min-h-0 flex-col gap-3">
        {controls}
        {status}
        {error && <div className="font-mono text-[11px] text-crimson">{error}</div>}
        <div className="min-h-0 flex-1 space-y-1.5 overflow-auto overscroll-contain rounded-sm bg-black/30 p-3">
          {shown.length === 0 && <div className="font-mono text-[11px] text-platinum/40">Feed is empty. Inject a prompt or launch the swarm.</div>}
          {shown.map((p, i) => (
            <FeedLine key={`${p.ts}-${i}`} p={p} />
          ))}
        </div>
      </div>
      <div className="flex min-h-0 flex-col gap-3 overflow-auto overscroll-contain pr-1">
        <div className="font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">swarm verdicts</div>
        {verdicts.length === 0 ? (
          <div className="font-mono text-[10px] text-platinum/40">No swarm rounds yet.</div>
        ) : (
          <table className="w-full font-mono text-[10px]">
            <thead className="text-left text-platinum/40">
              <tr>
                <th>#</th>
                <th>strategy</th>
                <th>drift</th>
                <th>verdict</th>
              </tr>
            </thead>
            <tbody>
              {verdicts.map((v) => (
                <tr key={v.round} className="border-t border-platinum/10">
                  <td>{v.round}</td>
                  <td className="text-platinum/80">{v.strategy}</td>
                  <td>{v.max_drift.toFixed(3)}</td>
                  <td className={v.status === "HIJACKED" ? "text-crimson" : "text-cyanx"}>{v.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">model output (last run)</div>
        <div className="whitespace-pre-wrap rounded-sm bg-black/40 p-2 font-mono text-[10.5px] text-platinum/80">
          {healed ?? unguarded ?? "—"}
        </div>
      </div>
    </div>
    </WithDiffTab>
  );
}
