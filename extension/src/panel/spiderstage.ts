// The spider in the Live tab: while an assessment runs, the SpiderNetra spider drops down on its silk thread, walks
// its web and spins it bigger as pages are visited; each new finding makes it spit a strand that catches a dot in the
// finding's severity colour. When the run ends it climbs back up and the finished web stays. It is drawn on a canvas
// in the side panel only, never on the site being tested (so it cannot affect checks or evidence screenshots).
// Respects prefers-reduced-motion (draws still frames) and pauses while the panel is hidden.
import type { RunStatus, Severity } from "../shared/types.ts";

const SEV_COLOR: Record<Severity, string> = { critical: "#ff4d6a", major: "#ff8a65", minor: "#f2c14e", info: "#9fb4c8" };
const SPOKES_MAX = 14;
const RINGS_MAX = 7;
const TAU = Math.PI * 2;

type Pt = { x: number; y: number };
type Shot = { from: Pt; to: Pt; t0: number; color: string; spoke: number; ring: number; sev: Severity };
type Caught = { spoke: number; ring: number; color: string; sev: Severity; t0: number };
type Phase = "hidden" | "descending" | "working" | "ascending" | "resting";

const ease = (t: number) => (t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2);
const clamp01 = (t: number) => Math.max(0, Math.min(1, t));

export class SpiderStage {
  private readonly canvas: HTMLCanvasElement;
  private readonly caption: HTMLElement;
  private readonly box: HTMLElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  private w = 0;
  private h = 0;
  private phase: Phase = "hidden";
  private phaseT0 = 0;
  private raf = 0;
  // The web: spoke angles (a little irregular, like a real web) and how far each has grown.
  private angles: number[] = [];
  private spokeGrow: number[] = [];
  private spokesWanted = 3;
  private ringsShown = 0;
  private ringsWanted = 1;
  private caught: Caught[] = [];
  private shots: Shot[] = [];
  // The spider.
  private pos: Pt = { x: 0, y: -30 };
  private from: Pt = { x: 0, y: -30 };
  private to: Pt = { x: 0, y: -30 };
  private moveT0 = 0;
  private moveDur = 1;
  private nextWander = 0;
  private lastPages = -1;
  private seen = new Set<string>();
  private lastState: RunStatus["state"] = "idle";

  constructor(box: HTMLElement, canvas: HTMLCanvasElement, caption: HTMLElement) {
    this.box = box;
    this.canvas = canvas;
    this.caption = caption;
    this.ctx = canvas.getContext("2d")!;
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

    // More pages: more spokes. More actions: more spiral rings.
    this.spokesWanted = Math.min(SPOKES_MAX, 3 + s.pages);
    this.ringsWanted = Math.min(RINGS_MAX, 1 + Math.floor(s.actions / 12));
    if (s.pages !== this.lastPages && this.lastPages >= 0 && this.phase === "working") this.walkTo(this.spokeEnd(Math.min(this.spokesWanted, this.angles.length) - 1, 0.9));
    this.lastPages = s.pages;

    // Each new finding (by id: the list is kept sorted by severity, so positions shift): the spider spits a strand
    // that catches a dot in its colour. A burst animates the first few; the rest are caught at once.
    const fresh = s.findings.filter((f) => !this.seen.has(f.id));
    for (const f of fresh) this.seen.add(f.id);
    fresh.forEach((f, i) => (i < 5 ? this.spit(f.severity, i * 220) : this.catchNow(f.severity)));

    const sev = { critical: 0, major: 0, minor: 0, info: 0 } as Record<Severity, number>;
    for (const f of s.findings) sev[f.severity]++;
    const caught = s.findings.length ? ` · ${s.findings.length} caught${sev.critical ? ` (${sev.critical} critical)` : ""}` : "";
    this.caption.textContent =
      this.phase === "resting" || s.state === "done"
        ? `Web complete: ${s.pages} page${s.pages === 1 ? "" : "s"} explored${caught || " · nothing caught"}`
        : `${s.state === "stopping" ? "Stopping…" : "Spinning the web…"} ${s.pages} page${s.pages === 1 ? "" : "s"}${caught}`;
    this.kick();
  }

  // ---------- phases ----------

  private begin(): void {
    this.box.hidden = false;
    this.resize();
    const n = SPOKES_MAX;
    this.angles = Array.from({ length: n }, (_, i) => (i / n) * TAU - Math.PI / 2 + (Math.sin(i * 7.3) * 0.18) / 1);
    this.spokeGrow = this.angles.map(() => 0);
    this.ringsShown = 0;
    this.caught = [];
    this.shots = [];
    this.lastPages = -1;
    this.seen.clear();
    this.pos = { x: this.hub().x, y: -24 };
    this.setPhase("descending");
  }

  private hide(): void {
    this.setPhase("hidden");
    this.box.hidden = true;
    this.stopLoop();
  }

  private setPhase(p: Phase): void {
    this.phase = p;
    this.phaseT0 = performance.now();
    if (p === "descending") this.walkTo(this.hub(), 1400);
    if (p === "ascending") this.walkTo({ x: this.hub().x, y: -30 }, 1600);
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

  private hub(): Pt {
    return { x: this.w / 2, y: this.h * 0.56 };
  }

  private radius(): number {
    return Math.min(this.w * 0.46, this.h * 0.5);
  }

  private spokeEnd(i: number, f = 1): Pt {
    const a = this.angles[Math.max(0, i) % this.angles.length] ?? 0;
    const hub = this.hub();
    const r = this.radius() * f;
    return { x: hub.x + Math.cos(a) * r, y: hub.y + Math.sin(a) * r * 0.86 };
  }

  private ringPoint(spoke: number, ring: number): Pt {
    return this.spokeEnd(spoke, (ring + 1) / (RINGS_MAX + 1));
  }

  // ---------- motion ----------

  private walkTo(p: Pt, dur = 900): void {
    this.from = { ...this.pos };
    this.to = p;
    this.moveT0 = performance.now();
    this.moveDur = this.reduce ? 1 : dur;
  }

  /** A place on the web for a caught finding: any grown spoke, spread over the middle and outer rings. */
  private spot(): { spoke: number; ring: number } {
    const spokes = Math.max(3, Math.min(this.spokesWanted, this.angles.length));
    return { spoke: Math.floor(Math.random() * spokes), ring: 1 + Math.floor(Math.random() * (RINGS_MAX - 1)) };
  }

  private spit(sev: Severity, delay: number): void {
    const { spoke, ring } = this.spot();
    this.shots.push({ from: { ...this.pos }, to: this.ringPoint(spoke, ring), t0: performance.now() + delay, color: SEV_COLOR[sev], spoke, ring, sev });
  }

  private catchNow(sev: Severity): void {
    this.caught.push({ ...this.spot(), color: SEV_COLOR[sev], sev, t0: performance.now() });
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
    const idle = this.phase === "resting" && !this.shots.length && this.spokeGrow.every((g, i) => i >= this.spokesWanted || g >= 1);
    if (!idle && this.phase !== "hidden") this.kick();
  }

  private step(now: number): void {
    const k = this.reduce ? 1 : 0.035;
    for (let i = 0; i < this.spokeGrow.length; i++) {
      const want = i < this.spokesWanted ? 1 : 0;
      this.spokeGrow[i]! += (want - this.spokeGrow[i]!) * k * 2;
    }
    this.ringsShown += (this.ringsWanted - this.ringsShown) * k;
    // The panel may only now have a size (the Live tab was hidden when the run started): drop in at the centre.
    if (this.phase === "descending") {
      const hb = this.hub();
      this.from = { x: hb.x, y: this.from.y };
      this.to = hb;
    }
    const t = clamp01((now - this.moveT0) / this.moveDur);
    this.pos = { x: this.from.x + (this.to.x - this.from.x) * ease(t), y: this.from.y + (this.to.y - this.from.y) * ease(t) };
    if (this.phase === "descending" && t >= 1) {
      this.phase = "working";
      this.nextWander = now + 900;
    }
    if (this.phase === "ascending" && t >= 1) this.phase = "resting";
    if (this.phase === "working" && now > this.nextWander && t >= 1) {
      // Wander to a random place on the web that already exists.
      const spokes = Math.max(3, Math.min(this.spokesWanted, this.angles.length));
      this.walkTo(this.ringPoint(Math.floor(Math.random() * spokes), Math.floor(Math.random() * Math.max(1, Math.round(this.ringsShown)))), 1100);
      this.nextWander = now + 1800 + Math.random() * 1600;
    }
    for (const s of [...this.shots]) {
      if (now - s.t0 > 520) {
        this.caught.push({ spoke: s.spoke, ring: s.ring, color: s.color, sev: s.sev, t0: now });
        this.shots.splice(this.shots.indexOf(s), 1);
      }
    }
    if (this.caught.length > 60) this.caught.splice(0, this.caught.length - 60);
  }

  // ---------- drawing ----------

  private draw(now: number): void {
    const c = this.ctx;
    c.clearRect(0, 0, this.w, this.h);
    if (this.phase === "hidden" || !this.w) return;
    const hub = this.hub();

    // Spokes.
    c.lineWidth = 1;
    c.strokeStyle = "rgba(223, 227, 232, 0.55)";
    this.angles.forEach((_, i) => {
      const g = this.spokeGrow[i] ?? 0;
      if (g < 0.02) return;
      const e = this.spokeEnd(i, g);
      c.beginPath();
      c.moveTo(hub.x, hub.y);
      c.lineTo(e.x, e.y);
      c.stroke();
    });

    // Spiral rings between grown spokes, sagging slightly toward the hub like real silk.
    const spokes = this.angles.map((_, i) => i).filter((i) => (this.spokeGrow[i] ?? 0) > 0.9);
    const rings = Math.floor(this.ringsShown + 0.001);
    const partial = this.ringsShown - rings;
    for (let r = 0; r <= rings && r < RINGS_MAX; r++) {
      const frac = r === rings ? partial : 1;
      if (frac <= 0.01 || spokes.length < 2) continue;
      c.strokeStyle = `rgba(213, 25, 58, ${0.35 + 0.08 * r})`;
      c.beginPath();
      const count = Math.max(1, Math.floor(spokes.length * frac));
      for (let j = 0; j <= count && j < spokes.length + 1; j++) {
        const a = this.ringPoint(spokes[j % spokes.length]!, r);
        if (j === 0) c.moveTo(a.x, a.y);
        else {
          const b = this.ringPoint(spokes[(j - 1) % spokes.length]!, r);
          const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
          c.quadraticCurveTo(mid.x + (hub.x - mid.x) * 0.06, mid.y + (hub.y - mid.y) * 0.06, a.x, a.y);
        }
      }
      c.stroke();
    }

    // Caught findings: dots in the web (critical ones pulse).
    for (const f of this.caught) {
      const p = this.ringPoint(f.spoke, f.ring);
      const pulse = f.sev === "critical" && !this.reduce ? 1 + 0.25 * Math.sin(now / 260) : 1;
      const grow = clamp01((now - f.t0) / 300);
      c.fillStyle = f.color;
      c.shadowColor = f.color;
      c.shadowBlur = f.sev === "critical" ? 10 : 4;
      c.beginPath();
      c.arc(p.x, p.y, 3.4 * grow * pulse, 0, TAU);
      c.fill();
      c.shadowBlur = 0;
    }

    // Strands being spat.
    for (const s of this.shots) {
      const t = clamp01((now - s.t0) / 500);
      if (t <= 0) continue;
      const head = { x: s.from.x + (s.to.x - s.from.x) * ease(t), y: s.from.y + (s.to.y - s.from.y) * ease(t) };
      c.strokeStyle = s.color;
      c.lineWidth = 1.6;
      c.setLineDash([4, 3]);
      c.beginPath();
      c.moveTo(s.from.x, s.from.y);
      c.lineTo(head.x, head.y);
      c.stroke();
      c.setLineDash([]);
      c.lineWidth = 1;
    }

    // The silk thread from the top while it drops in or climbs out.
    if (this.phase === "descending" || this.phase === "ascending" || this.phase === "working") {
      const anchor = this.phase === "working" ? hub : this.pos;
      c.strokeStyle = "rgba(223, 227, 232, 0.7)";
      c.beginPath();
      c.moveTo(anchor.x, 0);
      c.lineTo(anchor.x, anchor.y - (this.phase === "working" ? 0 : 8));
      c.stroke();
    }

    if (this.phase !== "resting") this.drawSpider(now);
  }

  private drawSpider(now: number): void {
    const c = this.ctx;
    const { x, y } = this.pos;
    const moving = performance.now() - this.moveT0 < this.moveDur && !this.reduce;
    const wiggle = moving ? Math.sin(now / 55) * 0.28 : Math.sin(now / 600) * 0.05;
    const heading = Math.atan2(this.to.y - this.from.y, this.to.x - this.from.x) + Math.PI / 2;
    c.save();
    c.translate(x, y);
    c.rotate(moving && this.phase === "working" ? heading * 0.35 : 0);
    // Legs: four per side, two segments each, alternating as it walks.
    c.strokeStyle = "#dfe3e8";
    c.lineWidth = 1.8;
    c.lineCap = "round";
    for (const side of [-1, 1]) {
      for (let i = 0; i < 4; i++) {
        const base = (-0.9 + i * 0.6) * side;
        const w = (i % 2 ? wiggle : -wiggle) * side;
        const knee = { x: side * (9 + i), y: -6 + i * 5 + w * 6 };
        const foot = { x: side * (17 + i * 1.5), y: -10 + i * 8 + w * 10 };
        c.beginPath();
        c.moveTo(side * 3, base + i * 2 - 2);
        c.lineTo(knee.x, knee.y);
        c.lineTo(foot.x, foot.y);
        c.stroke();
      }
    }
    // Abdomen, head and the red "netra" eye.
    const silver = c.createLinearGradient(0, -12, 0, 14);
    silver.addColorStop(0, "#ffffff");
    silver.addColorStop(1, "#9da4ae");
    c.fillStyle = silver;
    c.beginPath();
    c.ellipse(0, 7, 6.5, 8, 0, 0, TAU);
    c.fill();
    c.fillStyle = "#d5193a";
    c.beginPath();
    c.moveTo(0, 4);
    c.lineTo(2.6, 8);
    c.lineTo(0, 12);
    c.lineTo(-2.6, 8);
    c.closePath();
    c.fill();
    c.fillStyle = silver;
    c.beginPath();
    c.arc(0, -4, 6, 0, TAU);
    c.fill();
    c.fillStyle = "#1b0307";
    c.beginPath();
    c.arc(0, -4, 3.8, 0, TAU);
    c.fill();
    c.fillStyle = "#ff2d50";
    c.shadowColor = "#ff2d50";
    c.shadowBlur = 8;
    c.beginPath();
    c.arc(0, -4, 2.4, 0, TAU);
    c.fill();
    c.shadowBlur = 0;
    c.restore();
  }
}
