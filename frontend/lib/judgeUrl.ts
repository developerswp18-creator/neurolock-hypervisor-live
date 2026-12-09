/** Accepts `192.168.1.20`, `192.168.1.20:3000`, `mac.local` or a full URL; returns the /judge URL (or null if unusable). Credentials and paths are dropped. */
export function buildJudgeUrl(input: string, fallbackPort: string): string | null {
  const raw = input.trim();
  if (!raw) return null;
  try {
    const u = new URL(/^https?:\/\//i.test(raw) ? raw : `http://${raw}`);
    if (!/^[A-Za-z0-9.-]+$/.test(u.hostname)) return null;
    if (!u.port && fallbackPort) u.port = fallbackPort;
    return `${u.protocol}//${u.host}/judge`;
  } catch {
    return null;
  }
}

export const isLoopback = (h: string): boolean => /^(localhost|127\.|0\.0\.0\.0|\[?::1\]?)/i.test(h);
