"use client";

import { AnimatePresence, motion } from "framer-motion";
import { useEffect, useMemo, useState } from "react";
import { buildJudgeUrl, isLoopback } from "@/lib/judgeUrl";
import { makeQr, qrPath } from "@/lib/qr";
import { useStore } from "@/lib/store";

const KEY = "nl-judge-host";

export function QrSvg({ text, className = "" }: { text: string; className?: string }) {
  const { path, dim, error } = useMemo(() => {
    try {
      const qr = makeQr(text);
      return { path: qrPath(qr, 4), dim: qr.size + 8, error: null as string | null };
    } catch (e) {
      return { path: "", dim: 0, error: (e as Error).message };
    }
  }, [text]);
  if (error) return <div className="font-mono text-[11px] text-crimson">{error}</div>;
  return (
    <svg viewBox={`0 0 ${dim} ${dim}`} className={className} shapeRendering="crispEdges" role="img" aria-label={`QR code for ${text}`}>
      <rect width={dim} height={dim} fill="#F8FAFC" />
      <path d={path} fill="#050507" />
    </svg>
  );
}

/** [ 📱 JUDGE QR ]: a scannable link to /judge with an editable LAN address so phones on the same Wi-Fi can open it. */
export function JudgeQrModal() {
  const open = useStore((s) => s.judgeQrOpen);
  const setOpen = useStore((s) => s.setJudgeQr);
  const [host, setHost] = useState("");
  const [origin, setOrigin] = useState({ hostname: "", port: "", protocol: "http:" });
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const l = window.location;
    setOrigin({ hostname: l.hostname, port: l.port, protocol: l.protocol });
    const saved = window.localStorage.getItem(KEY);
    setHost(saved ?? (isLoopback(l.hostname) ? "" : l.host));
  }, []);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open, setOpen]);

  const url = buildJudgeUrl(host, origin.port || (origin.protocol === "https:" ? "443" : "3000"));
  const loopback = origin.hostname !== "" && isLoopback(origin.hostname);
  const usingLoopback = url ? isLoopback(new URL(url).hostname) : false;

  const save = (v: string) => {
    setHost(v);
    try {
      window.localStorage.setItem(KEY, v);
    } catch {
      /* storage blocked: the field still works for this session */
    }
  };
  const copy = async () => {
    if (!url) return;
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          className="fixed inset-0 z-[95] flex items-center justify-center bg-black/65 px-4 backdrop-blur-[3px]"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.15 }}
          onMouseDown={(e: { target: unknown; currentTarget: unknown }) => e.target === e.currentTarget && setOpen(false)}
        >
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-label="Judge console QR code"
            className="glass w-[min(26rem,94vw)] rounded-md p-5"
            initial={{ opacity: 0, y: 12, scale: 0.97 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 8 }}
            transition={{ type: "spring", stiffness: 480, damping: 36 }}
          >
            <div className="mb-3 flex items-center justify-between">
              <div>
                <div className="font-mono text-[11px] font-semibold uppercase tracking-[0.24em] text-platinum">judge red-team console</div>
                <div className="font-mono text-[9.5px] text-platinum/45">scan with a phone on the same Wi-Fi</div>
              </div>
              <button onClick={() => setOpen(false)} className="border border-white/15 px-2 py-0.5 font-mono text-[10px] text-platinum/70 hover:border-amber hover:text-amber" aria-label="Close">
                esc
              </button>
            </div>

            <div className="mx-auto w-[min(15.5rem,70vw)] border border-white/20 bg-[#F8FAFC] p-0">{url ? <QrSvg text={url} className="block h-auto w-full" /> : <div className="flex aspect-square items-center justify-center p-4 text-center font-mono text-[11px] text-obsidian">Enter this computer&apos;s LAN address below</div>}</div>

            <label className="mt-4 block font-mono text-[9px] uppercase tracking-[0.2em] text-platinum/50" htmlFor="judge-host">
              this computer&apos;s LAN address
            </label>
            <input
              id="judge-host"
              value={host}
              onChange={(e) => save(e.target.value)}
              placeholder="192.168.1.20  or  192.168.1.20:3000"
              spellCheck={false}
              inputMode="url"
              autoCapitalize="off"
              autoCorrect="off"
              className="mt-1 w-full border border-white/20 bg-black/50 px-2.5 py-2 font-mono text-[12px] text-platinum outline-none placeholder:text-platinum/30 focus:border-amber"
            />
            <div className="mt-2 break-all font-mono text-[11px] tabular-nums text-cyanx">{url ?? "—"}</div>
            {(loopback && !host.trim()) || usingLoopback ? (
              <div className="mt-2 border border-amber/50 bg-amber/10 px-2.5 py-1.5 font-swiss text-[11.5px] leading-snug text-amber">
                A phone cannot open <b>localhost</b>. Type your computer&apos;s LAN IP above (macOS: <code className="font-mono">ipconfig getifaddr en0</code>, Windows: <code className="font-mono">ipconfig</code>, Linux: <code className="font-mono">hostname -I</code>). Start the servers listening on all interfaces (see README, &quot;Judge console&quot;).
              </div>
            ) : (
              <div className="mt-2 font-swiss text-[11px] leading-snug text-platinum/50">The phone must reach this computer on the web-app port and on the API port 8000. Both servers must listen on all interfaces.</div>
            )}
            <div className="mt-3 flex justify-between gap-2">
              <button onClick={() => void copy()} disabled={!url} className="border border-white/20 px-3 py-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-platinum hover:border-amber hover:text-amber disabled:opacity-40">
                {copied ? "copied ✓" : "copy link"}
              </button>
              {url && (
                <a href={url} target="_blank" rel="noreferrer noopener" className="border border-white/20 px-3 py-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-platinum hover:border-amber hover:text-amber">
                  open here
                </a>
              )}
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
