"use client";

import { useState } from "react";
import { API, agentSnippet } from "@/lib/api";
import { DEMO_CLI_COMMAND } from "@/lib/commands";
import { useStore } from "@/lib/store";
import { Boundary, Btn } from "../ui";

/** Copy-paste 3-line Python snippet + live feed of what external agents are doing right now. */
export function AgentSnippet() {
  const feed = useStore((s) => s.interceptLog);
  const [copied, setCopied] = useState(false);
  const [copiedCli, setCopiedCli] = useState(false);
  const code = agentSnippet();
  const cli = API === "http://localhost:8000" ? DEMO_CLI_COMMAND : `${DEMO_CLI_COMMAND} --base-url ${API}`;

  const copyText = async (text: string, flag: (v: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(text);
      flag(true);
      setTimeout(() => flag(false), 1600);
    } catch {
      flag(false); // clipboard blocked (insecure context): the text stays selectable
    }
  };
  const copy = () => copyText(code, setCopied);

  return (
    <div className="space-y-2" data-nofocus>
      <div className="glass-inner space-y-1.5 p-2.5">
        <div className="flex items-center justify-between">
          <span className="font-mono text-[9px] uppercase tracking-[0.2em] text-amber">live terminal → browser demo · one line</span>
          <Btn tone="amber" onClick={() => void copyText(cli, setCopiedCli)}>
            {copiedCli ? "copied ✓" : "copy command"}
          </Btn>
        </div>
        <code className="block select-all overflow-x-auto whitespace-pre rounded-sm bg-black/50 px-2 py-1.5 font-mono text-[11px] text-platinum">$ {cli}</code>
        <div className="font-swiss text-[10.5px] leading-snug text-platinum/50">Run it in a terminal beside this window. Each step is a real request: laser scan, layer #24 fracture, eBPF block, self-healing, and the SHA-256 receipt prints back in the terminal.</div>
      </div>
      <div className="flex items-center justify-between">
        <span className="flex flex-wrap items-center gap-2 font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/45">
          live agent runtime firewall · POST /api/intercept <Boundary kind="enforced" compact />
        </span>
        <Btn tone="amber" onClick={() => void copy()}>
          {copied ? "copied ✓" : "copy snippet"}
        </Btn>
      </div>
      <pre className="select-all overflow-x-auto whitespace-pre rounded-sm border border-platinum/15 bg-black/50 p-2 font-mono text-[10px] leading-relaxed text-cyanx/90">{code}</pre>
      <div className="font-mono text-[9.5px] text-platinum/50">
        or loop through more scenarios: <span className="text-amber">python backend/live_agent_sim.py --source Cursor-IDE</span>
      </div>
      <div className="space-y-1">
        {feed.length === 0 && <div className="font-mono text-[10px] text-platinum/35">Waiting for an external agent to call the interceptor…</div>}
        {feed
          .slice(-6)
          .reverse()
          .map((e, i) => (
            <div key={`${e.ts}-${i}`} className="border-l-2 pl-2 font-mono text-[10px]" style={{ borderColor: e.allowed ? "#67E8F9" : "#EF4444" }}>
              <span className={e.allowed ? "text-cyanx" : "text-crimson"}>{e.allowed ? "ALLOWED" : "BLOCKED"}</span> <span className="text-platinum/80">{e.source_app}</span>{" "}
              <span className="text-platinum/50">
                {e.tool} · {e.latency_ms} ms {e.rules.length ? `· ${e.rules.join(",")}` : ""}
              </span>
              <div className="truncate text-platinum/35">{e.payload_preview}</div>
            </div>
          ))}
      </div>
    </div>
  );
}
