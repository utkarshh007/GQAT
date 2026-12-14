// The GQAT goat on the tested page (optional, "Show the goat on the page"): it storms in from the top on a bolt of
// lightning, its cape flying, then flies to each control it is about to press, rings it, and strikes it with
// lightning as it is clicked. Each strike leaves a short-lived glow; findings pop up as toasts and a small dashboard
// sits in the corner.
//
// It must not change what the scan measures, so it lives in a CLOSED shadow root on <html> (outside <body>): page
// queries, body text and markup do not see it; pointer-events are off and it is hidden from assistive technology; the
// engine hides it while taking evidence screenshots; it animates alongside the actions and never makes them wait.
// Everything is built with DOM calls and a constructed stylesheet, so a strict CSP or Trusted Types cannot block it.
// The goat picture arrives as a data: URL argument (pages that forbid data: images show the cape and the glow only).

/** Runs in the page (injected before page scripts on every document). Self-contained: no outer references. */
export function GOAT_OVERLAY(logo: string): void {
  const w = window as any;
  if (w.__netrasSpider) return;
  const NS = "http://www.w3.org/2000/svg";
  const CSS = `
  :host{all:initial}
  .root{position:fixed;inset:0;pointer-events:none;z-index:2147483647;font:12px/1.4 system-ui,-apple-system,"Segoe UI",sans-serif}
  canvas{position:fixed;inset:0}
  .flash{position:fixed;inset:0;background:radial-gradient(circle at var(--fx,50%) var(--fy,0%),rgba(200,255,230,.32),rgba(30,206,128,.08) 40%,transparent 70%);opacity:0}
  .flash.on{animation:flash .45s ease-out}
  @keyframes flash{0%{opacity:1}30%{opacity:.35}45%{opacity:.8}100%{opacity:0}}
  .goat{position:fixed;left:0;top:0;width:76px;height:76px;margin:-38px 0 0 -38px;transition:transform .42s cubic-bezier(.25,.8,.25,1);will-change:transform}
  .bob{position:absolute;inset:0;animation:bob 1.6s ease-in-out infinite}
  @keyframes bob{50%{transform:translateY(-5px)}}
  .cape{position:absolute;left:6px;top:30px;width:66px;height:58px;transform-origin:50% 0;animation:cape .7s ease-in-out infinite alternate;filter:drop-shadow(0 6px 6px rgba(11,31,37,.4))}
  .goat.fly .cape{animation-duration:.22s}
  @keyframes cape{from{transform:skewX(-10deg) scaleY(.94)}to{transform:skewX(8deg) scaleY(1.04)}}
  .face{position:absolute;inset:0;width:76px;height:76px;border-radius:50%;filter:drop-shadow(0 0 7px rgba(30,206,128,.85)) drop-shadow(0 6px 8px rgba(11,31,37,.5))}
  .aura{position:absolute;inset:-8px;border-radius:50%;border:2px solid rgba(30,206,128,.55);animation:aura 1.2s ease-out infinite}
  @keyframes aura{from{transform:scale(.8);opacity:.9}to{transform:scale(1.35);opacity:0}}
  .goat.charge .face{filter:drop-shadow(0 0 14px rgba(190,255,225,1)) drop-shadow(0 0 4px #fff)}
  .ring{position:fixed;border:2.5px solid #1ece80;border-radius:10px;box-shadow:0 0 0 4px rgba(30,206,128,.18),0 0 24px rgba(30,206,128,.35);transition:all .3s ease;opacity:0}
  .ring.on{opacity:1;animation:pulse 1s ease-in-out infinite}
  @keyframes pulse{50%{box-shadow:0 0 0 9px rgba(30,206,128,.08),0 0 30px rgba(30,206,128,.45)}}
  .ripple{position:fixed;width:16px;height:16px;margin:-8px 0 0 -8px;border-radius:50%;border:3px solid #bff7dc;box-shadow:0 0 12px #1ece80;animation:rip .6s ease-out forwards}
  @keyframes rip{to{transform:scale(5);opacity:0}}
  .hud{position:fixed;left:14px;bottom:14px;width:300px;background:rgba(18,49,58,.94);color:#e2e8f0;border:1px solid rgba(30,206,128,.35);border-radius:14px;padding:11px 13px;box-shadow:0 18px 40px -12px rgba(0,0,0,.6)}
  .hud .h{display:flex;align-items:center;gap:8px;font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#fff;font-weight:700}
  .hud .dot{color:#1ece80}
  .chip{background:#1ece80;color:#0b1f25;border-radius:999px;padding:1px 8px;font-size:11px;letter-spacing:.02em;text-transform:none}
  .stats{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-top:8px}
  .stat{background:rgba(255,255,255,.06);border-radius:8px;padding:5px 6px;text-align:center;color:#94a3b8}
  .stat b{display:block;font-size:16px;color:#fff;font-variant-numeric:tabular-nums}
  .sev{display:flex;gap:6px;margin-top:8px}
  .sev span{flex:1;text-align:center;border-radius:8px;padding:4px 0;font-weight:700;font-variant-numeric:tabular-nums}
  .s-critical{background:#7f1d1d;color:#fecaca}.s-major{background:#9a3412;color:#fed7aa}.s-minor{background:#854d0e;color:#fef08a}.s-info{background:#1e3a8a;color:#bfdbfe}
  .bar{height:6px;border-radius:9px;background:rgba(255,255,255,.12);margin-top:9px;overflow:hidden}
  .bar div{height:100%;width:0;background:linear-gradient(90deg,#0b7d4e,#1ece80);transition:width 1s linear}
  .toasts{position:fixed;right:14px;top:14px;width:340px;display:flex;flex-direction:column;gap:8px}
  .toast{border-radius:12px;padding:9px 12px;color:#fff;box-shadow:0 14px 30px -10px rgba(0,0,0,.5);animation:in .35s ease-out}
  .toast b{display:block;font-size:11px;letter-spacing:.1em;text-transform:uppercase;opacity:.85}
  .toast.critical{background:#b91c1c}.toast.major{background:#c2410c}.toast.minor{background:#a16207}.toast.info{background:#1d4ed8}
  @keyframes in{from{transform:translateX(30px);opacity:0}}
  @media (prefers-reduced-motion:reduce){.bob,.cape,.aura{animation:none}.flash.on{animation:none}}`;

  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const el = (tag: string, cls?: string, text?: string) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const svgEl = (tag: string, attrs: Record<string, string>) => {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    return e;
  };
  /** A cape in GQAT teal with a green lining, flying behind the goat. */
  const capeSvg = () => {
    const s = svgEl("svg", { viewBox: "0 0 58 50", class: "cape", "aria-hidden": "true" });
    const g = svgEl("linearGradient", { id: "gqcape", x1: "0", y1: "0", x2: "0", y2: "1" });
    g.append(svgEl("stop", { offset: "0", "stop-color": "#2f6b73" }), svgEl("stop", { offset: "1", "stop-color": "#12313a" }));
    const defs = svgEl("defs", {});
    defs.append(g);
    s.append(defs, svgEl("path", { d: "M8 2 Q29 8 50 2 L56 44 Q46 38 40 46 Q32 38 25 47 Q18 39 10 46 Q6 40 2 44 Z", fill: "url(#gqcape)", stroke: "#1ece80", "stroke-width": "1.6" }));
    return s;
  };

  let host: HTMLElement | null = null;
  let root: HTMLElement, goat: HTMLElement, ring: HTMLElement, flash: HTMLElement, hud: HTMLElement, toasts: HTMLElement, canvas: HTMLCanvasElement, ctx: CanvasRenderingContext2D | null;
  let pos = { x: Math.round(innerWidth * 0.72), y: 110 };
  /** Live lightning bolts and the glow each strike leaves behind. */
  type Bolt = { from: { x: number; y: number }; to: { x: number; y: number }; t0: number; seed: number; big: boolean };
  const bolts: Bolt[] = [];
  const scorch: { x: number; y: number; t0: number }[] = [];
  let raf = 0;
  let hudState: any = {};

  function mount(): boolean {
    if (host && host.isConnected) return true;
    if (!document.documentElement) return false;
    host = document.createElement("netras-spider");
    host.setAttribute("aria-hidden", "true");
    host.style.cssText = "all:initial;position:fixed;inset:0;pointer-events:none;z-index:2147483647";
    const shadow = host.attachShadow({ mode: "closed" });
    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(CSS);
      shadow.adoptedStyleSheets = [sheet];
    } catch {
      const st = document.createElement("style");
      st.textContent = CSS;
      shadow.append(st);
    }
    root = el("div", "root");
    canvas = document.createElement("canvas");
    ctx = canvas.getContext("2d");
    flash = el("div", "flash");
    ring = el("div", "ring");
    goat = el("div", "goat");
    const bob = el("div", "bob");
    const face = document.createElement("img");
    face.className = "face";
    face.alt = "";
    face.src = logo;
    bob.append(capeSvg(), el("div", "aura"), face);
    goat.append(bob);
    hud = el("div", "hud");
    toasts = el("div", "toasts");
    root.append(canvas, flash, ring, goat, hud, toasts);
    shadow.append(root);
    document.documentElement.append(host);
    resize();
    // The entrance: from above the page, down on a bolt of lightning.
    place(pos.x, -80, false);
    requestAnimationFrame(() => {
      place(pos.x, 110);
      strike({ x: pos.x, y: -10 }, { x: pos.x, y: 110 }, true);
    });
    renderHud();
    return true;
  }
  function resize(): void {
    if (!canvas) return;
    canvas.width = innerWidth * devicePixelRatio;
    canvas.height = innerHeight * devicePixelRatio;
    canvas.style.width = innerWidth + "px";
    canvas.style.height = innerHeight + "px";
  }
  function place(x: number, y: number, animate = true): void {
    if (!goat) return;
    goat.style.transition = animate && !reduce ? "" : "none";
    if (animate && Math.hypot(x - pos.x, y - pos.y) > 30) {
      goat.classList.add("fly");
      setTimeout(() => goat.classList.remove("fly"), 450);
    }
    pos = { x, y };
    goat.style.transform = `translate(${x}px, ${y}px)`;
  }

  // ---------- lightning ----------

  /** A seeded random generator, so a bolt keeps its shape between frames and flickers only when asked to. */
  const rng = (seed: number) => () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;
  /** The jagged path of a bolt from a to b, by midpoint displacement. */
  function boltPath(a: { x: number; y: number }, b: { x: number; y: number }, rand: () => number, rough: number): { x: number; y: number }[] {
    let pts = [a, b];
    let off = Math.max(12, Math.hypot(b.x - a.x, b.y - a.y) * rough);
    for (let gen = 0; gen < 5; gen++) {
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
  function strokePath(c: CanvasRenderingContext2D, pts: { x: number; y: number }[]): void {
    c.beginPath();
    c.moveTo(pts[0]!.x, pts[0]!.y);
    for (const p of pts.slice(1)) c.lineTo(p.x, p.y);
    c.stroke();
  }
  function strike(from: { x: number; y: number }, to: { x: number; y: number }, big = false): void {
    bolts.push({ from, to, t0: performance.now(), seed: 1 + Math.floor(Math.random() * 1e6), big });
    scorch.push({ x: to.x, y: to.y, t0: performance.now() });
    if (scorch.length > 12) scorch.shift();
    if (!reduce && flash) {
      flash.style.setProperty("--fx", `${to.x}px`);
      flash.style.setProperty("--fy", `${to.y}px`);
      flash.classList.remove("on");
      void flash.offsetWidth;
      flash.classList.add("on");
    }
    goat?.classList.add("charge");
    setTimeout(() => goat?.classList.remove("charge"), 260);
    if (!raf) raf = requestAnimationFrame(frame);
  }
  function frame(now: number): void {
    raf = 0;
    if (!ctx) return;
    const c = ctx;
    c.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
    c.clearRect(0, 0, innerWidth, innerHeight);
    c.lineCap = "round";
    c.lineJoin = "round";
    // Scorch glow where each strike landed, fading over three seconds.
    for (const s of scorch) {
      const a = 1 - (now - s.t0) / 3000;
      if (a <= 0) continue;
      const g = c.createRadialGradient(s.x, s.y, 0, s.x, s.y, 22);
      g.addColorStop(0, `rgba(190,255,225,${0.55 * a})`);
      g.addColorStop(1, "rgba(30,206,128,0)");
      c.fillStyle = g;
      c.beginPath();
      c.arc(s.x, s.y, 22, 0, Math.PI * 2);
      c.fill();
    }
    for (let i = bolts.length - 1; i >= 0; i--) {
      const b = bolts[i]!;
      const age = now - b.t0;
      const life = b.big ? 900 : 650;
      if (age > life) {
        bolts.splice(i, 1);
        continue;
      }
      // Re-jag twice early on, so the bolt flickers, then hold the shape while it fades.
      const rand = rng(b.seed + (reduce ? 0 : Math.min(2, Math.floor(age / 70))));
      const main = boltPath(b.from, b.to, rand, 0.32);
      const a = age < 60 ? 1 : 1 - (age - 60) / (life - 60);
      c.shadowColor = "#1ece80";
      c.shadowBlur = b.big ? 26 : 18;
      c.strokeStyle = `rgba(30,206,128,${0.85 * a})`;
      c.lineWidth = b.big ? 7 : 5;
      strokePath(c, main);
      c.shadowBlur = 8;
      c.strokeStyle = `rgba(240,255,248,${a})`;
      c.lineWidth = b.big ? 2.6 : 1.8;
      strokePath(c, main);
      // Two or three forks off the main bolt.
      for (let k = 0; k < (b.big ? 3 : 2); k++) {
        const at = main[Math.floor(main.length * (0.3 + 0.4 * rand()))]!;
        const ang = Math.atan2(b.to.y - b.from.y, b.to.x - b.from.x) + (rand() - 0.5) * 1.6;
        const len = 18 + rand() * 30;
        const fork = boltPath(at, { x: at.x + Math.cos(ang) * len, y: at.y + Math.sin(ang) * len }, rand, 0.4);
        c.strokeStyle = `rgba(190,255,225,${0.7 * a})`;
        c.lineWidth = 1.2;
        strokePath(c, fork);
      }
      c.shadowBlur = 0;
    }
    if (bolts.length || scorch.some((s) => now - s.t0 < 3000)) raf = requestAnimationFrame(frame);
  }

  function renderHud(): void {
    if (!hud) return;
    const s = hudState;
    const sev = s.sev || {};
    const fmt = (sec: number) => `${Math.floor(sec / 60)}:${String(Math.floor(sec % 60)).padStart(2, "0")}`;
    const head = el("div", "h");
    head.append(el("span", "dot", "⚡"), document.createTextNode(" GQAT "), el("span", "chip", s.mode || "starting"));
    const stats = el("div", "stats");
    for (const [n, label] of [[s.pages || 0, "pages"], [s.actions || 0, "strikes"], [fmt(s.elapsed || 0), "elapsed"]] as [string | number, string][]) {
      const st = el("div", "stat");
      st.append(el("b", undefined, String(n)), document.createTextNode(label));
      stats.append(st);
    }
    const sv = el("div", "sev");
    for (const k of ["critical", "major", "minor", "info"]) sv.append(el("span", `s-${k}`, `${sev[k] || 0} ${k}`));
    const bar = el("div", "bar");
    const fill = el("div");
    fill.style.width = `${s.total ? Math.min(100, (100 * (s.elapsed || 0)) / s.total) : 0}%`;
    bar.append(fill);
    hud.replaceChildren(head, stats, sv, bar);
  }

  w.__netrasSpider = {
    /** Fly to the control at (x, y), ringing the target rectangle if given. The goat hovers above and to one side. */
    point(x: number, y: number, rect?: { x: number; y: number; w: number; h: number }) {
      if (!mount()) return;
      if (rect) {
        Object.assign(ring.style, { left: `${rect.x - 6}px`, top: `${rect.y - 6}px`, width: `${rect.w + 12}px`, height: `${rect.h + 12}px` });
        ring.classList.add("on");
      }
      const side = x > innerWidth - 140 ? -1 : 1;
      const gx = Math.max(40, Math.min(innerWidth - 40, x + side * 70));
      const gy = Math.max(44, Math.min(innerHeight - 44, y - 80));
      place(gx, gy);
    },
    /** A click at (x, y): the goat strikes it with lightning. */
    tap(x: number, y: number) {
      if (!mount()) return;
      strike({ x: pos.x, y: pos.y - 18 }, { x, y });
      const r = el("div", "ripple");
      Object.assign(r.style, { left: `${x}px`, top: `${y}px` });
      root.append(r);
      setTimeout(() => r.remove(), 700);
      setTimeout(() => ring.classList.remove("on"), 450);
    },
    toast(severity: string, title: string) {
      if (!mount()) return;
      const t = el("div", `toast ${severity}`);
      t.append(el("b", undefined, severity), document.createTextNode(title));
      toasts.prepend(t);
      while (toasts.children.length > 4) toasts.lastChild!.remove();
      setTimeout(() => t.remove(), 8000);
    },
    hud(next: any) {
      hudState = { ...hudState, ...next };
      if (mount()) renderHud();
    },
    /** Hidden while the engine takes an evidence screenshot. */
    hide(on: boolean) {
      if (host) host.style.display = on ? "none" : "";
    },
  };
  addEventListener("resize", resize);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => mount());
  else mount();
}
