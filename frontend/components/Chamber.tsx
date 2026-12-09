"use client";

import { AnimatePresence } from "framer-motion";
import { smoothstep } from "@/lib/layout";
import { useStore } from "@/lib/store";
import type { StationId } from "@/lib/types";
import { STATIONS, StationCard, StationExpanded } from "./StationFrame";
import { EntropyStation } from "./stations/EntropyStation";
import { GuardrailStation } from "./stations/GuardrailStation";
import { McpStation } from "./stations/McpStation";
import { RedTeamStation } from "./stations/RedTeamStation";

const POS: Record<StationId, string> = {
  "mcp-station": "left-[2vw] top-[11vh]",
  "entropy-station": "left-[2vw] bottom-[4vh]",
  "redteam-station": "right-[2vw] top-[11vh]",
  "guardrail-station": "right-[2vw] bottom-[4vh]",
};

function Content({ id, expanded }: { id: StationId; expanded: boolean }) {
  switch (id) {
    case "mcp-station":
      return <McpStation expanded={expanded} />;
    case "entropy-station":
      return <EntropyStation expanded={expanded} />;
    case "redteam-station":
      return <RedTeamStation expanded={expanded} />;
    case "guardrail-station":
      return <GuardrailStation expanded={expanded} />;
  }
}

/** The four floating HUD stations. They fade in as scroll passes 60%; the wrapper has no transform so Framer's layout maths stays exact. */
export function Chamber() {
  const q = useStore((s) => Math.round(s.progress * 100));
  const focus = useStore((s) => s.focus);
  const p = q / 100;

  return (
    <>
      {STATIONS.map((meta, k) => {
        const reveal = smoothstep(0.64 + k * 0.025, 0.74 + k * 0.025, p);
        const active = reveal > 0.9;
        return (
          <div
            key={meta.id}
            id={meta.id}
            className={`fixed z-20 h-[clamp(250px,38vh,420px)] w-[clamp(280px,24vw,430px)] ${POS[meta.id]}`}
            style={{
              opacity: focus === meta.id ? 0 : reveal,
              filter: reveal < 1 ? `blur(${(1 - reveal) * 8}px)` : undefined,
              pointerEvents: active && !focus ? "auto" : "none",
              visibility: reveal < 0.01 && focus !== meta.id ? "hidden" : "visible",
            }}
          >
            <StationCard meta={meta}>
              <Content id={meta.id} expanded={false} />
            </StationCard>
          </div>
        );
      })}

      <AnimatePresence>
        {focus && (
          <StationExpanded key={focus} meta={STATIONS.find((s) => s.id === focus) ?? STATIONS[0]}>
            <Content id={focus} expanded />
          </StationExpanded>
        )}
      </AnimatePresence>
    </>
  );
}
