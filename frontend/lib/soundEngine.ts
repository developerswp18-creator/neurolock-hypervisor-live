/**
 * Zero-dependency procedural audio: sub-bass hum, Geiger ticks, hydraulic magnetic-lock chime.
 * Everything is synthesised from oscillators and filtered noise. The AudioContext is created lazily
 * on the first enable() call, which must come from a user gesture.
 */
type ACtor = typeof AudioContext;

class SoundEngine {
  private ctx: AudioContext | null = null;
  private master: GainNode | null = null;
  private humGain: GainNode | null = null;
  private humFilter: BiquadFilterNode | null = null;
  private noise: AudioBuffer | null = null;
  private nodes: (OscillatorNode | AudioBufferSourceNode)[] = [];
  private lastTick = 0;
  private lastSfx: Record<string, number> = {};
  private _enabled = false;

  get enabled(): boolean {
    return this._enabled;
  }

  private ensure(): AudioContext | null {
    if (typeof window === "undefined") return null;
    if (this.ctx) return this.ctx;
    const AC: ACtor | undefined =
      window.AudioContext ?? (window as unknown as { webkitAudioContext?: ACtor }).webkitAudioContext;
    if (!AC) return null;
    const ctx = new AC();
    this.ctx = ctx;

    this.master = ctx.createGain();
    this.master.gain.value = 0;
    this.master.connect(ctx.destination);

    // 1 s of white noise, reused by every noise-based effect
    const buf = ctx.createBuffer(1, ctx.sampleRate, ctx.sampleRate);
    const d = buf.getChannelData(0);
    for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
    this.noise = buf;

    this.startHum(ctx);
    return ctx;
  }

  private startHum(ctx: AudioContext): void {
    if (!this.master) return;
    this.humFilter = ctx.createBiquadFilter();
    this.humFilter.type = "lowpass";
    this.humFilter.frequency.value = 160;
    this.humGain = ctx.createGain();
    this.humGain.gain.value = 0.32;
    this.humFilter.connect(this.humGain).connect(this.master);

    const make = (type: OscillatorType, freq: number, gain: number) => {
      const o = ctx.createOscillator();
      o.type = type;
      o.frequency.value = freq;
      const g = ctx.createGain();
      g.gain.value = gain;
      o.connect(g).connect(this.humFilter as BiquadFilterNode);
      o.start();
      this.nodes.push(o);
      return o;
    };
    make("sine", 41, 0.9);
    make("sine", 61.7, 0.45);
    make("triangle", 82.3, 0.18);

    // slow breathing LFO on the hum level
    const lfo = ctx.createOscillator();
    lfo.frequency.value = 0.13;
    const depth = ctx.createGain();
    depth.gain.value = 0.08;
    lfo.connect(depth).connect(this.humGain.gain);
    lfo.start();
    this.nodes.push(lfo);
  }

  async enable(): Promise<void> {
    const ctx = this.ensure();
    if (!ctx || !this.master) return;
    if (ctx.state === "suspended") await ctx.resume();
    this._enabled = true;
    this.master.gain.cancelScheduledValues(ctx.currentTime);
    this.master.gain.setTargetAtTime(0.55, ctx.currentTime, 0.4);
  }

  disable(): void {
    this._enabled = false;
    if (!this.ctx || !this.master) return;
    this.master.gain.cancelScheduledValues(this.ctx.currentTime);
    this.master.gain.setTargetAtTime(0, this.ctx.currentTime, 0.12);
  }

  /** 0..1. Opens the hum filter and raises level as the system gets more anxious. */
  setTension(x: number): void {
    if (!this._enabled || !this.ctx || !this.humFilter || !this.humGain) return;
    const t = Math.min(1, Math.max(0, x));
    this.humFilter.frequency.setTargetAtTime(160 + 520 * t, this.ctx.currentTime, 0.3);
    this.humGain.gain.setTargetAtTime(0.32 + 0.3 * t, this.ctx.currentTime, 0.3);
  }

  private ready(name: string, minGapMs: number): AudioContext | null {
    if (!this._enabled || !this.ctx || !this.master) return null;
    const now = performance.now();
    if (now - (this.lastSfx[name] ?? 0) < minGapMs) return null;
    this.lastSfx[name] = now;
    return this.ctx;
  }

  private noiseBurst(
    ctx: AudioContext,
    t: number,
    dur: number,
    type: BiquadFilterType,
    f0: number,
    f1: number,
    gain: number,
    q = 1,
  ): void {
    if (!this.noise || !this.master) return;
    const src = ctx.createBufferSource();
    src.buffer = this.noise;
    src.loop = true;
    const f = ctx.createBiquadFilter();
    f.type = type;
    f.Q.value = q;
    f.frequency.setValueAtTime(f0, t);
    f.frequency.exponentialRampToValueAtTime(Math.max(20, f1), t + dur);
    const g = ctx.createGain();
    g.gain.setValueAtTime(0.0001, t);
    g.gain.exponentialRampToValueAtTime(gain, t + Math.min(0.02, dur / 4));
    g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    src.connect(f).connect(g).connect(this.master);
    src.start(t, Math.random() * 0.5);
    src.stop(t + dur + 0.05);
  }

  private tone(ctx: AudioContext, t: number, f0: number, f1: number, dur: number, gain: number, type: OscillatorType = "sine"): void {
    if (!this.master) return;
    const o = ctx.createOscillator();
    o.type = type;
    o.frequency.setValueAtTime(f0, t);
    if (f1 !== f0) o.frequency.exponentialRampToValueAtTime(Math.max(10, f1), t + dur);
    const g = ctx.createGain();
    g.gain.setValueAtTime(0.0001, t);
    g.gain.exponentialRampToValueAtTime(gain, t + 0.008);
    g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    o.connect(g).connect(this.master);
    o.start(t);
    o.stop(t + dur + 0.05);
  }

  /** Geiger-style ticks; the count scales with intensity (0..1). */
  geiger(intensity: number): void {
    if (!this._enabled || !this.ctx) return;
    const now = performance.now();
    if (now - this.lastTick < 60) return;
    this.lastTick = now;
    const ctx = this.ctx;
    const n = 1 + Math.round(Math.min(1, Math.max(0, intensity)) * 7);
    for (let i = 0; i < n; i++) {
      const t = ctx.currentTime + Math.random() * 0.12;
      this.noiseBurst(ctx, t, 0.012, "highpass", 2800, 2800, 0.35 + Math.random() * 0.25);
    }
  }

  /** Soft sonar blip for a nominal MCP probe. */
  blip(): void {
    const ctx = this.ready("blip", 70);
    if (!ctx) return;
    this.tone(ctx, ctx.currentTime, 1200, 900, 0.07, 0.05);
  }

  /** Layer fracture: sub boom plus glassy crackle. */
  fracture(): void {
    const ctx = this.ready("fracture", 800);
    if (!ctx) return;
    const t = ctx.currentTime;
    this.tone(ctx, t, 90, 32, 0.9, 0.9);
    this.noiseBurst(ctx, t, 0.6, "lowpass", 4000, 250, 0.5);
    for (let i = 0; i < 9; i++) this.noiseBurst(ctx, t + 0.05 + Math.random() * 0.5, 0.02, "highpass", 3500, 3500, 0.3);
  }

  /** Heavy hydraulic magnetic lock: thud, pneumatic hiss, steel clunk, then a bell-like chime. */
  magnetLock(): void {
    const ctx = this.ready("lock", 900);
    if (!ctx) return;
    const t = ctx.currentTime;
    this.tone(ctx, t, 150, 38, 0.45, 1.0); // thud
    this.noiseBurst(ctx, t, 0.7, "bandpass", 3200, 380, 0.35, 2.5); // hydraulic hiss
    this.tone(ctx, t + 0.28, 95, 70, 0.1, 0.55, "square"); // latch clunk
    this.noiseBurst(ctx, t + 0.28, 0.06, "lowpass", 1800, 600, 0.5);
    const base = 660;
    [
      [1, 0.16],
      [2.76, 0.09],
      [5.4, 0.045],
    ].forEach(([ratio, g]) => this.tone(ctx, t + 0.42, base * ratio, base * ratio, 2.0, g));
  }

  /** Low descending alarm for an unprotected hijack. */
  alarm(): void {
    const ctx = this.ready("alarm", 1500);
    if (!ctx) return;
    const t = ctx.currentTime;
    for (let i = 0; i < 3; i++) this.tone(ctx, t + i * 0.28, 330, 220, 0.24, 0.16, "sawtooth");
  }

  /** Short rising confirmation when a layer is healed. */
  heal(): void {
    const ctx = this.ready("heal", 900);
    if (!ctx) return;
    const t = ctx.currentTime;
    [523.25, 659.25, 783.99].forEach((f, i) => this.tone(ctx, t + i * 0.09, f, f, 0.5, 0.07));
  }
}

export const sound = new SoundEngine();
