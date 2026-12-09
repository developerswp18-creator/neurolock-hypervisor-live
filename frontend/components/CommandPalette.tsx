"use client";

import { AnimatePresence, motion } from "framer-motion";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { STATION_ORDER, buildCommands, filterCommands, goStation } from "@/lib/commands";
import { toggleDemo } from "@/lib/demo";
import { resetStage } from "@/lib/stage";
import { useStore } from "@/lib/store";

const isTyping = (t: EventTarget | null): boolean => {
  const el = t as HTMLElement | null;
  if (!el || !el.tagName) return false;
  return el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable;
};

/**
 * Global keyboard layer.
 *   Cmd/Ctrl+K  command palette
 *   1-4         zoom into stations 01-04
 *   Space       start / pause / resume the Auto Judge Demo
 *   R           reset the stage between judge runs (scars, alerts, demo state)
 *   Esc         palette first, then back to overview (handled in Experience)
 */
export function CommandPalette() {
  const open = useStore((s) => s.paletteOpen);
  const setOpen = useStore((s) => s.setPalette);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);

  const commands = useMemo(() => (open ? buildCommands() : []), [open]);
  const results = useMemo(() => filterCommands(commands, q), [commands, q]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        const next = !useStore.getState().paletteOpen;
        useStore.getState().setPalette(next);
        return;
      }
      if (useStore.getState().paletteOpen || e.metaKey || e.ctrlKey || e.altKey || e.repeat) return;
      if (isTyping(e.target)) return;
      if (e.key >= "1" && e.key <= "4") {
        goStation(STATION_ORDER[Number(e.key) - 1].id);
        return;
      }
      if (e.key.toLowerCase() === "r") {
        e.preventDefault();
        resetStage();
        return;
      }
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (e.code === "Space" && tag !== "BUTTON" && tag !== "A") {
        e.preventDefault();
        toggleDemo();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (open) {
      setQ("");
      setSel(0);
      setTimeout(() => input.current?.focus(), 30);
    }
  }, [open]);
  useEffect(() => setSel(0), [q]);
  useEffect(() => {
    list.current?.querySelector<HTMLElement>(`[data-idx="${sel}"]`)?.scrollIntoView({ block: "nearest" });
  }, [sel]);

  const run = (i: number) => {
    const c = results[i];
    if (!c) return;
    setOpen(false);
    setTimeout(() => void c.run(), 60);
  };

  const onInputKey = (e: ReactKeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation(); // do not also zoom the camera out
      setOpen(false);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setSel((s) => Math.min(results.length - 1, s + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setSel((s) => Math.max(0, s - 1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      run(sel);
    }
  };

  let lastGroup = "";
  return (
    <AnimatePresence>
      {open && (
        <motion.div
          key="palette"
          className="fixed inset-0 z-[90] flex items-start justify-center bg-black/55 px-4 pt-[16vh] backdrop-blur-[3px]"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.14 }}
          onMouseDown={(e: { target: unknown; currentTarget: unknown }) => e.target === e.currentTarget && setOpen(false)}
        >
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-label="Command palette"
            className="glass w-[min(40rem,94vw)] overflow-hidden rounded-md"
            initial={{ opacity: 0, y: -10, scale: 0.97 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -6, scale: 0.98 }}
            transition={{ type: "spring", stiffness: 520, damping: 38 }}
          >
            <div className="flex items-center gap-3 border-b border-white/10 px-4 py-3">
              <span className="font-mono text-[11px] text-amber">⌘K</span>
              <input
                ref={input}
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={onInputKey}
                placeholder="Type a command: zoom, scan, attack, demo, export…"
                spellCheck={false}
                role="combobox"
                aria-expanded="true"
                aria-controls="nl-cmd-list"
                aria-activedescendant={results[sel] ? `cmd-${results[sel].id}` : undefined}
                aria-label="Search commands"
                className="min-w-0 flex-1 bg-transparent font-swiss text-[15px] text-platinum outline-none placeholder:text-platinum/35"
              />
              <span className="rounded-sm border border-white/15 px-1.5 font-mono text-[10px] text-platinum/50">esc</span>
            </div>
            <ul id="nl-cmd-list" ref={list} role="listbox" className="max-h-[48vh] overflow-auto overscroll-contain py-1.5">
              {results.length === 0 && <li className="px-4 py-6 text-center font-mono text-[11px] text-platinum/40">No matching command</li>}
              {results.map((c, i) => {
                const head = c.group !== lastGroup;
                lastGroup = c.group;
                return (
                  <li key={c.id} role="presentation">
                    {head && <div className="px-4 pb-1 pt-2 font-mono text-[9px] uppercase tracking-[0.24em] text-platinum/35">{c.group}</div>}
                    <div
                      id={`cmd-${c.id}`}
                      data-idx={i}
                      role="option"
                      aria-selected={i === sel}
                      onMouseMove={() => setSel(i)}
                      onClick={() => run(i)}
                      className={`mx-1.5 flex cursor-pointer items-center justify-between rounded-sm px-3 py-2 font-swiss text-[13.5px] ${i === sel ? "bg-white/10 text-platinum" : "text-platinum/75"}`}
                    >
                      <span>{c.title}</span>
                      {c.keys && <kbd className="rounded border border-white/15 bg-black/30 px-1.5 font-mono text-[10px] text-platinum/60">{c.keys}</kbd>}
                    </div>
                  </li>
                );
              })}
            </ul>
            <div className="flex items-center justify-between border-t border-white/10 px-4 py-2 font-mono text-[10px] text-platinum/40">
              <span>↑↓ navigate · ↵ run · 1–4 stations · space demo · R reset</span>
              <span>NeuroLock</span>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
