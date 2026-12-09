/**
 * Client-side recomputation of the NeuroLock audit chain.
 *
 *   payload_hash_i = SHA256(canonical_event_i)
 *   h_i            = SHA256( index | kind | ts(6dp) | payload_hash_i | h_{i-1} )      i.e. SHA256(event_i || h_{i-1})
 *   root           = Merkle root over [h_0 .. h_n] (hex-string concatenation, last leaf duplicated on odd levels)
 *
 * Runs entirely in the browser: Web Crypto when available, a small pure-JS SHA-256 otherwise (plain-http LAN demos).
 */

export interface AuditReceipt {
  index: number;
  kind: string;
  ts: number;
  payload_hash: string;
  prev_hash: string;
  sha256_hash: string;
  merkle_root: string;
  summary: string;
  payload?: string;
}

export interface Integrity {
  ok: boolean;
  checked: number;
  total: number | null;
  badIndex: number | null;
  reason: string | null;
  expected: string | null;
  got: string | null;
  clientRoot: string | null;
  /** true: recomputed root equals the server's; false: differs; null: not comparable (partial window) */
  rootMatch: boolean | null;
}

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Pure-JS SHA-256 over UTF-8 text. Fallback only. */
export function sha256Fallback(text: string): string {
  const data = new TextEncoder().encode(text);
  const bitLen = data.length * 8;
  const padded = new Uint8Array((((data.length + 9 + 63) >> 6) << 6));
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
  view.setUint32(padded.length - 4, bitLen >>> 0);
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }
  return Array.from(h, (x) => x.toString(16).padStart(8, "0")).join("");
}

export async function sha256Hex(text: string): Promise<string> {
  const subtle = typeof crypto !== "undefined" ? crypto.subtle : undefined;
  if (subtle) {
    const buf = await subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return sha256Fallback(text);
}

export async function merkleRoot(leaves: string[]): Promise<string> {
  if (leaves.length === 0) return "0".repeat(64);
  let level = [...leaves];
  while (level.length > 1) {
    if (level.length % 2) level.push(level[level.length - 1]);
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(await sha256Hex(level[i] + level[i + 1]));
    level = next;
  }
  return level[0];
}

export const chainInput = (r: AuditReceipt): string => [r.index, r.kind, r.ts.toFixed(6), r.payload_hash, r.prev_hash].join("|");

/** Recompute every link. Stops at the first broken node and reports which one and why. */
export async function verifyChain(receipts: AuditReceipt[], server?: { length?: number; merkle_root?: string }): Promise<Integrity> {
  const base: Integrity = { ok: false, checked: 0, total: server?.length ?? null, badIndex: null, reason: null, expected: null, got: null, clientRoot: null, rootMatch: null };
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    if (r.payload !== undefined) {
      const ph = await sha256Hex(r.payload);
      if (ph !== r.payload_hash) return { ...base, checked: i, badIndex: r.index, reason: "event payload no longer matches its recorded hash", expected: r.payload_hash, got: ph };
    }
    const h = await sha256Hex(chainInput(r));
    if (h !== r.sha256_hash) return { ...base, checked: i, badIndex: r.index, reason: "chained hash mismatch", expected: r.sha256_hash, got: h };
    if (i > 0 && r.prev_hash !== receipts[i - 1].sha256_hash) return { ...base, checked: i, badIndex: r.index, reason: "link to the previous node is broken", expected: receipts[i - 1].sha256_hash, got: r.prev_hash };
  }
  const clientRoot = await merkleRoot(receipts.map((r) => r.sha256_hash));
  const full = server?.length !== undefined && server.length === receipts.length;
  return { ...base, ok: true, checked: receipts.length, clientRoot, rootMatch: full && server?.merkle_root ? server.merkle_root === clientRoot : null };
}

export interface Mutation {
  receipts: AuditReceipt[];
  index: number;
  description: string;
}

/**
 * Mutate ONE field of ONE receipt in a copy of the chain (never the real one).
 * Preferred: threat level CRITICAL -> LOW inside the recorded event; fallbacks keep the test meaningful on a young chain.
 */
export function mutateOne(receipts: AuditReceipt[]): Mutation | null {
  const tries: [string, string][] = [
    ['"CRITICAL"', '"LOW"'],
    ['"BLOCK"', '"ALLOW"'],
    ['"CONTAINED"', '"CLEAN"'],
    ['"MALICIOUS"', '"SAFE"'],
  ];
  for (const [from, to] of tries) {
    for (let i = receipts.length - 1; i >= 0; i--) {
      const p = receipts[i].payload;
      if (p && p.includes(from)) {
        const copy = receipts.map((r) => ({ ...r }));
        copy[i].payload = p.replace(from, to);
        return { receipts: copy, index: receipts[i].index, description: `event field ${from.replace(/"/g, "")} → ${to.replace(/"/g, "")} in receipt #${String(receipts[i].index).padStart(2, "0")}` };
      }
    }
  }
  if (receipts.length === 0) return null;
  const i = Math.floor(receipts.length / 2);
  const copy = receipts.map((r) => ({ ...r }));
  copy[i].kind = copy[i].kind === "scan" ? "scam" : "scan";
  return { receipts: copy, index: receipts[i].index, description: `receipt kind ${receipts[i].kind} → ${copy[i].kind} at #${String(receipts[i].index).padStart(2, "0")}` };
}
