"use client";

import { useStore } from "@/lib/store";
import { startDemo, stopDemo } from "@/lib/demo";
import { sound } from "@/lib/soundEngine";
import { Led } from "./ui";

const act = (p: number) => (p < 0.3 ? "ACT I · MACRO" : p < 0.6 ? "ACT II · MONOLITH" : "ACT III · FORENSIC CHAMBER");

export function TopBar() {
  const p = useStore((s) => s.progress);
  const backend = useStore((s) => s.backend);
  const provider = useStore((s) => s.llmProvider);
  const audioOn = useStore((s) => s.audioOn);
  const setAudio = useStore((s) => s.setAudio);
  const demoActive = useStore((s) => s.demo.active);
  const armed = useStore((s) => s.guardrailEnabled);

  const toggleAudio = async () => {
    if (audioOn) {
      sound.disable();
      setAudio(false);
    } else {
      await sound.enable();
      setAudio(sound.enabled);
    }
  };

  const skip = () => {
    const max = document.documentElement.scrollHeight - window.innerHeight;
    window.scrollTo({ top: max * 0.86, behavior: "smooth" });
  };

  return (
    <header className="pointer-events-none fixed inset-x-0 top-0 z-50">
      <div className="pointer-events-auto flex items-center justify-between px-[2vw] py-3 font-mono text-[10px] uppercase tracking-[0.22em] text-platinum/80">
        <div className="flex items-center gap-4">
          <span className="text-[13px] font-semibold tracking-[0.35em] text-platinum">NEUROLOCK</span>
          <span className="hidden text-platinum/40 md:inline">{act(p)}</span>
        </div>
        <div className="flex items-center gap-3 md:gap-5">
          <span className="hidden items-center gap-2 md:flex" title={`LLM: ${provider}`} role="status">
            <Led on={backend === "online"} color={backend === "online" ? (armed ? "#67E8F9" : "#F59E0B") : "#EF4444"} pulse={backend === "connecting"} />
            {backend === "online"
              ? armed
                ? "API · LIVE (HYPERVISOR ARMED)"
                : "API · LIVE (GUARDRAIL OFF)"
              : backend === "connecting"
                ? "API · CONNECTING…"
                : "API · OFFLINE · RETRYING"}
          </span>
          <button
            onClick={() => (demoActive ? stopDemo() : void startDemo())}
            className={`border px-2 py-1 transition-colors ${demoActive ? "border-crimson text-crimson" : "border-amber/60 text-amber hover:bg-amber/10"}`}
          >
            {demoActive ? "[ ■ stop demo ]" : "[ ▶ auto judge demo ]"}
          </button>
          <button onClick={() => useStore.getState().setJudgeQr(true)} className="rounded-sm border border-white/15 px-1.5 py-0.5 text-platinum/70 transition-colors hover:border-amber hover:text-amber" title="QR code for the phone red-team console (/judge)">
            [ 📱 judge qr ]
          </button>
          <button onClick={() => useStore.getState().setPalette(true)} className="rounded-sm border border-white/15 px-1.5 py-0.5 text-platinum/70 transition-colors hover:border-amber hover:text-amber" aria-label="Open command palette" title="Command palette (Ctrl/Cmd+K). Keys: 1-4 stations, Space demo">
            ⌘K
          </button>
          {p < 0.8 && (
            <button onClick={skip} className="transition-colors hover:text-amber">
              [ skip → chamber ]
            </button>
          )}
          <button onClick={toggleAudio} className={`transition-colors hover:text-amber ${audioOn ? "text-amber" : ""}`} aria-pressed={audioOn}>
            [ audio: {audioOn ? "on" : "off"} ]
          </button>
        </div>
      </div>
      <div className="h-px w-full bg-platinum/10">
        <div className="h-full bg-gradient-to-r from-amber to-crimson" style={{ width: `${p * 100}%` }} />
      </div>
    </header>
  );
}
