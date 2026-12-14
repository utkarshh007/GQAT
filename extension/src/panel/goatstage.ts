// The goat in the Live tab: while an assessment runs, the GQAT goat storms down out of the clouds on a bolt of
// lightning, cape flying, and hovers over a board of the site's buttons. Every action it takes on the site, it hurls
// a bolt at the next button, which lights up as pressed. Each new finding is a strike that marks a button in the
// finding's severity colour. When the run ends it flies back up into the clouds and the board stays lit.
// It is drawn on a canvas in the side panel only, never on the site being tested (so it cannot affect checks or
// evidence screenshots). Respects prefers-reduced-motion (no flicker, instant moves) and pauses while the panel is
// hidden.
import type { RunStatus, Severity } from "../shared/types.ts";
import { GQAT_LOGO_SMALL } from "../shared/logo-data.ts";

const SEV_COLOR: Record<Severity, string> = { critical: "#ff4d6a", major: "#ff8a65", minor: "#f2c14e", info: "#9fb4c8" };
const COLS = 6;
const ROWS = 3;
const TAU = Math.PI * 2;

type Pt = { x: number; y: number };
type Button = { lit: number; color: string | null; sev: Severity | null };
type Bolt = { from: Pt; to: Pt; t0: number; seed: number; big: boolean; target: number; color: string | null; sev: Severity | null };
type Phase = "hidden" | "descending" | "working" | "ascending" | "resting";

const ease = (t: number) => (t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2);
const clamp01 = (t: number) => Math.max(0, Math.min(1, t));
const rng = (seed: number) => () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;

export class GoatStage {
  private readonly canvas: HTMLCanvasElement;
  private readonly caption: HTMLElement;
  private readonly box: HTMLElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  private readonly face = new Image();
  private w = 0;
  private h = 0;
  private phase: Phase = "hidden";
  private raf = 0;
  private buttons: Button[] = [];
  private nextButton = 0;
  private bolts: Bolt[] = [];
  private queue: { color: string | null; sev: Severity | null }[] = [];
  private nextStrikeAt = 0;
  private flashAt = -1e9;
  // The goat.
  private pos: Pt = { x: 0, y: -40 };
  private from: Pt = { x: 0, y: -40 };
  private to: Pt = { x: 0, y: -40 };
  private moveT0 = 0;
  private moveDur = 1;
  private lastActions = -1;
  private seen = new Set<string>();
  private lastState: RunStatus["state"] = "idle";

  constructor(box: HTMLElement, canvas: HTMLCanvasElement, caption: HTMLElement) {
    this.box = box;
    this.canvas = canvas;
    this.caption = caption;
    this.ctx = canvas.getContext("2d")!;
    this.face.src = GQAT_LOGO_SMALL;
    new ResizeObserver(() => this.resize()).observe(canvas);
    document.addEventListener("visibilitychange", () => (document.hidden ? this.stopLoop() : this.kick()));
    this.resize();
  }

  // ---------- driven by the run status ----------

  update(s: RunStatus): void {
    const running = s.state === "running" || s.state === "stopping";
    if (running && (this.phase === "hidden" || this.phase === "resting" || this.lastState === "done" || this.lastState === "idle")) this.begin();
    if (!running && s.state === "done" && (this.phase === "working" || this.phase === "descending")) this.setPhase("ascending");
    if (s.state === "idle" && this.phase !== "hidden" && !running) this.hide();
    this.lastState = s.state;
    if (this.phase === "hidden") return;

    // New actions on the site: a bolt for each (a burst animates up to four, the rest light at once).
    if (this.lastActions >= 0 && s.actions > this.lastActions) {
      const n = s.actions - this.lastActions;
      for (let i = 0; i < Math.min(n, 4); i++) this.queue.push({ color: null, sev: null });
      for (let i = 4; i < n; i++) this.light(null, null);
    }
    this.lastActions = s.actions;

    // Each new finding (by id: the list is sorted by severity, so positions shift) is a strike in its colour.
    const fresh = s.findings.filter((f) => !this.seen.has(f.id));
    for (const f of fresh) this.seen.add(f.id);
    fresh.forEach((f, i) => (i < 5 ? this.queue.push({ color: SEV_COLOR[f.severity], sev: f.severity }) : this.light(SEV_COLOR[f.severity], f.severity)));

    const sev = { critical: 0, major: 0, minor: 0, info: 0 } as Record<Severity, number>;
    for (const f of s.findings) sev[f.severity]++;
    const found = s.findings.length ? ` · ${s.findings.length} found${sev.critical ? ` (${sev.critical} critical)` : ""}` : "";
    const pages = `${s.pages} page${s.pages === 1 ? "" : "s"}`;
    this.caption.textContent =
      s.recon === "mapping"
        ? `Scouting the whole application… ${pages}`
        : s.recon === "review"
          ? `Map ready: ${s.map?.counts.live ?? 0} live pages, ${s.map?.counts.hidden ?? 0} hidden. Review it below.`
          : this.phase === "resting" || s.state === "done"
        ? `Storm over: ${pages} tested, ${s.actions} strikes${found || " · nothing found"}`
        : `${s.state === "stopping" ? "Stopping…" : "Striking every button…"} ${pages} · ${s.actions} strikes${found}`;
    this.kick();
  }

  // ---------- phases ----------

  private begin(): void {
    this.box.hidden = false;
    this.resize();
    this.buttons = Array.from({ length: COLS * ROWS }, () => ({ lit: 0, color: null, sev: null }));
    this.nextButton = 0;
    this.bolts = [];
    this.queue = [];
    this.lastActions = -1;
    this.seen.clear();
    this.pos = { x: this.home().x, y: -40 };
    this.setPhase("descending");
  }

  private hide(): void {
    this.phase = "hidden";
    this.box.hidden = true;
    this.stopLoop();
  }

  private setPhase(p: Phase): void {
    this.phase = p;
    if (p === "descending") {
      this.moveTo(this.home(), 1100);
      // The entrance: a big bolt from the clouds to where it lands.
      this.bolts.push({ from: { x: this.home().x, y: 0 }, to: this.home(), t0: performance.now() + 250, seed: 7, big: true, target: -1, color: null, sev: null });
      this.flashAt = performance.now() + 250;
    }
    if (p === "ascending") this.moveTo({ x: this.home().x, y: -50 }, 1300);
    this.kick();
  }

  // ---------- geometry ----------

  private resize(): void {
    const r = this.canvas.getBoundingClientRect();
    if (!r.width) return;
    const dpr = window.devicePixelRatio || 1;
    this.w = r.width;
    this.h = r.height;
    this.canvas.width = Math.round(r.width * dpr);
    this.canvas.height = Math.round(r.height * dpr);
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    this.draw(performance.now());
  }

  /** Where the goat hovers between strikes. */
  private home(): Pt {
    return { x: this.w / 2, y: this.h * 0.3 };
  }

  /** The board of buttons sits in the lower half, above the caption. */
  private buttonRect(i: number): { x: number; y: number; w: number; h: number } {
    const pad = 14;
    const top = this.h * 0.5;
    const bottom = this.h - 30;
    const cw = (this.w - pad * 2) / COLS;
    const ch = (bottom - top) / ROWS;
    const col = i % COLS;
    const row = Math.floor(i / COLS);
    return { x: pad + col * cw + 4, y: top + row * ch + 3, w: cw - 8, h: ch - 6 };
  }

  private centre(i: number): Pt {
    const r = this.buttonRect(i);
    return { x: r.x + r.w / 2, y: r.y + r.h / 2 };
  }

  // ---------- motion ----------

  private moveTo(p: Pt, dur = 700): void {
    this.from = { ...this.pos };
    this.to = p;
    this.moveT0 = performance.now();
    this.moveDur = this.reduce ? 1 : dur;
  }

  /** The next button to press: in order across the board, starting a fresh board when it is full. */
  private take(): number {
    if (this.nextButton >= this.buttons.length) {
      for (const b of this.buttons) if (!b.sev) Object.assign(b, { lit: 0, color: null });
      this.nextButton = 0;
    }
    return this.nextButton++;
  }

  private light(color: string | null, sev: Severity | null): void {
    const i = this.take();
    Object.assign(this.buttons[i]!, { lit: 1, color, sev });
  }

  private kick(): void {
    if (this.raf || this.phase === "hidden" || document.hidden) return;
    this.raf = requestAnimationFrame((t) => this.frame(t));
  }

  private stopLoop(): void {
    if (this.raf) cancelAnimationFrame(this.raf);
    this.raf = 0;
  }

  private frame(now: number): void {
    this.raf = 0;
    this.step(now);
    this.draw(now);
    const idle = this.phase === "resting" && !this.bolts.length && !this.queue.length;
    if (!idle && this.phase !== "hidden") this.kick();
  }

  private step(now: number): void {
    // The panel may only now have a size (the Live tab was hidden when the run started): land in the middle.
    if (this.phase === "descending") this.to = this.home();
    const t = clamp01((now - this.moveT0) / this.moveDur);
    this.pos = { x: this.from.x + (this.to.x - this.from.x) * ease(t), y: this.from.y + (this.to.y - this.from.y) * ease(t) };
    if (this.phase === "descending" && t >= 1) this.phase = "working";
    if (this.phase === "ascending" && t >= 1) this.phase = "resting";

    // Throw the next bolt: fly above the target, then strike.
    if (this.queue.length && now >= this.nextStrikeAt && (this.phase === "working" || this.phase === "descending")) {
      const q = this.queue.shift()!;
      const target = this.take();
      const c = this.centre(target);
      const hover = { x: Math.max(30, Math.min(this.w - 30, c.x + (c.x < this.w / 2 ? 34 : -34))), y: this.h * 0.3 };
      this.moveTo(hover, 260);
      this.bolts.push({ from: { x: hover.x, y: hover.y + 6 }, to: c, t0: now + (this.reduce ? 0 : 260), seed: 1 + Math.floor(Math.random() * 1e6), big: !!q.sev, target, color: q.color, sev: q.sev });
      this.nextStrikeAt = now + (this.reduce ? 60 : 520);
    }
    for (let i = this.bolts.length - 1; i >= 0; i--) {
      const b = this.bolts[i]!;
      if (now - b.t0 > (b.big ? 520 : 380)) {
        if (b.target >= 0) Object.assign(this.buttons[b.target]!, { lit: 1, color: b.color ?? this.buttons[b.target]!.color, sev: b.sev ?? this.buttons[b.target]!.sev });
        this.bolts.splice(i, 1);
      }
    }
  }

  // ---------- drawing ----------

  private draw(now: number): void {
    const c = this.ctx;
    c.clearRect(0, 0, this.w, this.h);
    if (this.phase === "hidden" || !this.w) return;
    this.drawClouds(now);

    // The flash of a strike lights the whole sky for a moment.
    const flashing = this.bolts.some((b) => now >= b.t0 && now - b.t0 < 90);
    if ((flashing || (now >= this.flashAt && now - this.flashAt < 200)) && !this.reduce) {
      c.fillStyle = "rgba(190, 255, 225, 0.10)";
      c.fillRect(0, 0, this.w, this.h);
    }

    // The board of buttons.
    this.buttons.forEach((b, i) => {
      const r = this.buttonRect(i);
      const pulse = b.sev === "critical" && !this.reduce ? 0.6 + 0.4 * Math.sin(now / 240) : 1;
      c.lineWidth = 1;
      c.fillStyle = b.lit ? (b.color ? b.color + "33" : "rgba(30, 206, 128, 0.16)") : "rgba(255, 255, 255, 0.05)";
      c.strokeStyle = b.lit ? (b.color ?? "#1ece80") : "rgba(140, 217, 196, 0.25)";
      if (b.lit) {
        c.shadowColor = b.color ?? "#1ece80";
        c.shadowBlur = 8 * pulse;
      }
      this.roundRect(r.x, r.y, r.w, r.h, 5);
      c.fill();
      c.stroke();
      c.shadowBlur = 0;
      // A tiny label bar, like a button's text.
      c.fillStyle = b.lit ? "rgba(240, 255, 248, 0.75)" : "rgba(140, 217, 196, 0.25)";
      c.fillRect(r.x + r.w * 0.25, r.y + r.h / 2 - 1.5, r.w * 0.5, 3);
    });

    for (const b of this.bolts) this.drawBolt(b, now);
    if (this.phase !== "resting") this.drawGoat(now);
  }

  private drawClouds(now: number): void {
    const c = this.ctx;
    const drift = this.reduce ? 0 : (now / 90) % 60;
    c.fillStyle = "rgba(140, 217, 196, 0.10)";
    for (let i = -1; i < this.w / 60 + 1; i++) {
      const x = i * 60 + drift;
      c.beginPath();
      c.arc(x, 6, 22, 0, TAU);
      c.arc(x + 26, 2, 18, 0, TAU);
      c.arc(x + 44, 8, 14, 0, TAU);
      c.fill();
    }
  }

  private drawBolt(b: Bolt, now: number): void {
    const age = now - b.t0;
    if (age < 0) return;
    const life = b.big ? 520 : 380;
    const a = age < 60 ? 1 : clamp01(1 - (age - 60) / (life - 60));
    const rand = rng(b.seed + (this.reduce ? 0 : Math.min(2, Math.floor(age / 70))));
    const pts = this.jag(b.from, b.to, rand);
    const c = this.ctx;
    c.lineCap = "round";
    c.lineJoin = "round";
    c.shadowColor = b.color ?? "#1ece80";
    c.shadowBlur = b.big ? 18 : 12;
    c.strokeStyle = b.color ? b.color : `rgba(30, 206, 128, ${0.9 * a})`;
    c.globalAlpha = a;
    c.lineWidth = b.big ? 5 : 3.5;
    this.line(pts);
    c.shadowBlur = 6;
    c.strokeStyle = "#f0fff8";
    c.lineWidth = b.big ? 1.8 : 1.3;
    this.line(pts);
    c.globalAlpha = 1;
    c.shadowBlur = 0;
  }

  /** A jagged path from a to b, by midpoint displacement. */
  private jag(a: Pt, b: Pt, rand: () => number): Pt[] {
    let pts = [a, b];
    let off = Math.max(10, Math.hypot(b.x - a.x, b.y - a.y) * 0.35);
    for (let gen = 0; gen < 4; gen++) {
      const next = [pts[0]!];
      for (let i = 1; i < pts.length; i++) {
        const p = pts[i - 1]!, q = pts[i]!;
        const dx = q.x - p.x, dy = q.y - p.y, len = Math.hypot(dx, dy) || 1;
        const d = (rand() - 0.5) * off;
        next.push({ x: (p.x + q.x) / 2 + (-dy / len) * d, y: (p.y + q.y) / 2 + (dx / len) * d }, q);
      }
      pts = next;
      off /= 2;
    }
    return pts;
  }

  private line(pts: Pt[]): void {
    const c = this.ctx;
    c.beginPath();
    c.moveTo(pts[0]!.x, pts[0]!.y);
    for (const p of pts.slice(1)) c.lineTo(p.x, p.y);
    c.stroke();
  }

  private roundRect(x: number, y: number, w: number, h: number, r: number): void {
    const c = this.ctx;
    c.beginPath();
    c.moveTo(x + r, y);
    c.arcTo(x + w, y, x + w, y + h, r);
    c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r);
    c.arcTo(x, y, x + w, y, r);
    c.closePath();
  }

  private drawGoat(now: number): void {
    const c = this.ctx;
    const moving = now - this.moveT0 < this.moveDur && !this.reduce;
    const bob = this.reduce ? 0 : Math.sin(now / 260) * 3;
    const { x } = this.pos;
    const y = this.pos.y + bob;
    const size = 56;
    // The cape: it streams out behind the direction of flight and flutters.
    const dir = Math.sign(this.to.x - this.from.x) || 1;
    const flap = this.reduce ? 0 : Math.sin(now / (moving ? 45 : 140)) * (moving ? 7 : 3);
    const trail = moving ? -dir * 22 : 0;
    const grad = c.createLinearGradient(x, y, x, y + 44);
    grad.addColorStop(0, "#2f6b73");
    grad.addColorStop(1, "#12313a");
    c.fillStyle = grad;
    c.strokeStyle = "#1ece80";
    c.lineWidth = 1.4;
    c.beginPath();
    c.moveTo(x - 15, y + 4);
    c.quadraticCurveTo(x - 18 + trail * 0.5, y + 26, x - 20 + trail + flap, y + 42);
    c.lineTo(x - 6 + trail + flap * 0.6, y + 36);
    c.lineTo(x + 4 + trail + flap, y + 44);
    c.lineTo(x + 12 + trail + flap * 0.6, y + 36);
    c.lineTo(x + 20 + trail + flap, y + 42);
    c.quadraticCurveTo(x + 18 + trail * 0.5, y + 26, x + 15, y + 4);
    c.closePath();
    c.fill();
    c.stroke();
    // A green aura, brighter while a bolt is being thrown.
    const charging = this.bolts.some((b) => now >= b.t0 - 120 && now - b.t0 < 120);
    const glow = c.createRadialGradient(x, y, size * 0.3, x, y, size * 0.85);
    glow.addColorStop(0, charging ? "rgba(220, 255, 238, 0.55)" : "rgba(30, 206, 128, 0.32)");
    glow.addColorStop(1, "rgba(30, 206, 128, 0)");
    c.fillStyle = glow;
    c.beginPath();
    c.arc(x, y, size * 0.85, 0, TAU);
    c.fill();
    if (this.face.complete && this.face.naturalWidth) c.drawImage(this.face, x - size / 2, y - size / 2, size, size);
    // Sparks crackling off the horns.
    if (!this.reduce) {
      const rand = rng(Math.floor(now / 90));
      c.strokeStyle = "rgba(190, 255, 225, 0.9)";
      c.lineWidth = 1;
      for (let k = 0; k < 3; k++) {
        const ang = -Math.PI / 2 + (rand() - 0.5) * 2.2;
        const r0 = size * 0.5;
        c.beginPath();
        c.moveTo(x + Math.cos(ang) * r0, y + Math.sin(ang) * r0);
        c.lineTo(x + Math.cos(ang + 0.15) * (r0 + 6), y + Math.sin(ang + 0.15) * (r0 + 6));
        c.lineTo(x + Math.cos(ang - 0.1) * (r0 + 11), y + Math.sin(ang - 0.1) * (r0 + 11));
        c.stroke();
      }
    }
  }
}
