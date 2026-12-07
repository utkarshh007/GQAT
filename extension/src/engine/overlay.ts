// The spider on the tested page (optional, "Show the spider on the page"): it hangs on a silk thread, walks to what it
// is about to press, spins web lines between the places it has touched, rings its target, ripples on each click, pops
// up each finding and keeps a small dashboard in the corner. Adapted from the first Netras spider's overlay.
//
// It must not change what the scan measures, so it lives in a CLOSED shadow root on <html> (outside <body>): page
// queries, body text and markup do not see it; pointer-events are off and it is hidden from assistive technology; the
// engine hides it while taking evidence screenshots; it animates alongside the actions and never makes them wait.
// Everything is built with DOM calls and a constructed stylesheet, so a strict CSP or Trusted Types cannot block it.

/** Runs in the page (injected before page scripts on every document). Self-contained: no outer references. */
export function SPIDER_OVERLAY(): void {
  const w = window as any;
  if (w.__netrasSpider) return;
  const NS = "http://www.w3.org/2000/svg";
  const CSS = `
  :host{all:initial}
  .root{position:fixed;inset:0;pointer-events:none;z-index:2147483647;font:12px/1.4 system-ui,-apple-system,"Segoe UI",sans-serif}
  canvas{position:fixed;inset:0}
  .sp{position:fixed;left:0;top:0;width:54px;height:54px;margin:-27px 0 0 -27px;transition:transform .35s cubic-bezier(.3,.7,.2,1);will-change:transform;filter:drop-shadow(0 6px 8px rgba(12,28,59,.45))}
  .sp svg{width:54px;height:54px;transition:transform .25s}
  .sp.walk .leg{animation:legs .16s ease-in-out infinite alternate}
  .sp.walk .leg.b{animation-delay:.08s}
  @keyframes legs{from{transform:rotate(-9deg)}to{transform:rotate(9deg)}}
  .leg{transform-box:fill-box;transform-origin:center}
  .thread{position:fixed;top:0;width:1.5px;background:linear-gradient(rgba(148,163,184,.15),rgba(148,163,184,.85));transition:height .35s cubic-bezier(.3,.7,.2,1),left .35s cubic-bezier(.3,.7,.2,1)}
  .ring{position:fixed;border:2.5px solid #e10600;border-radius:10px;box-shadow:0 0 0 4px rgba(225,6,0,.18),0 0 24px rgba(225,6,0,.35);transition:all .3s ease;opacity:0}
  .ring.on{opacity:1;animation:pulse 1s ease-in-out infinite}
  @keyframes pulse{50%{box-shadow:0 0 0 9px rgba(225,6,0,.08),0 0 30px rgba(225,6,0,.45)}}
  .ripple{position:fixed;width:16px;height:16px;margin:-8px 0 0 -8px;border-radius:50%;border:3px solid #e10600;animation:rip .7s ease-out forwards}
  @keyframes rip{to{transform:scale(5);opacity:0}}
  .hud{position:fixed;left:14px;bottom:14px;width:300px;background:rgba(12,28,59,.92);color:#e2e8f0;border-radius:14px;padding:11px 13px;box-shadow:0 18px 40px -12px rgba(0,0,0,.6)}
  .hud .h{display:flex;align-items:center;gap:8px;font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#fff;font-weight:700}
  .hud .dot{color:#ff4d45}
  .chip{background:#e10600;color:#fff;border-radius:999px;padding:1px 8px;font-size:11px;letter-spacing:.02em;text-transform:none}
  .stats{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-top:8px}
  .stat{background:rgba(255,255,255,.06);border-radius:8px;padding:5px 6px;text-align:center;color:#94a3b8}
  .stat b{display:block;font-size:16px;color:#fff;font-variant-numeric:tabular-nums}
  .sev{display:flex;gap:6px;margin-top:8px}
  .sev span{flex:1;text-align:center;border-radius:8px;padding:4px 0;font-weight:700;font-variant-numeric:tabular-nums}
  .s-critical{background:#7f1d1d;color:#fecaca}.s-major{background:#9a3412;color:#fed7aa}.s-minor{background:#854d0e;color:#fef08a}.s-info{background:#1e3a8a;color:#bfdbfe}
  .bar{height:6px;border-radius:9px;background:rgba(255,255,255,.12);margin-top:9px;overflow:hidden}
  .bar div{height:100%;width:0;background:linear-gradient(90deg,#e10600,#ff7a59);transition:width 1s linear}
  .toasts{position:fixed;right:14px;top:14px;width:340px;display:flex;flex-direction:column;gap:8px}
  .toast{border-radius:12px;padding:9px 12px;color:#fff;box-shadow:0 14px 30px -10px rgba(0,0,0,.5);animation:in .35s ease-out}
  .toast b{display:block;font-size:11px;letter-spacing:.1em;text-transform:uppercase;opacity:.85}
  .toast.critical{background:#b91c1c}.toast.major{background:#c2410c}.toast.minor{background:#a16207}.toast.info{background:#1d4ed8}
  @keyframes in{from{transform:translateX(30px);opacity:0}}
  .hidden{display:none}`;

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
  // The first spider: navy body, red diamond, eight legs that walk.
  const spiderSvg = () => {
    const s = svgEl("svg", { viewBox: "0 0 64 64", "aria-hidden": "true" });
    const legs = svgEl("g", { stroke: "#0c1c3b", "stroke-width": "3.2", "stroke-linecap": "round", fill: "none" });
    const L: [string, string][] = [["a", "M26 30 L14 22 L5 26"], ["b", "M26 34 L12 34 L4 40"], ["a", "M27 38 L15 46 L9 56"], ["b", "M28 27 L20 14 L12 9"], ["b", "M38 30 L50 22 L59 26"], ["a", "M38 34 L52 34 L60 40"], ["b", "M37 38 L49 46 L55 56"], ["a", "M36 27 L44 14 L52 9"]];
    for (const [k, d] of L) legs.append(svgEl("path", { class: `leg ${k}`, d }));
    s.append(legs, svgEl("ellipse", { cx: "32", cy: "38", rx: "10.5", ry: "12", fill: "#0c1c3b" }), svgEl("path", { d: "M32 31 l3.5 5 -3.5 5 -3.5-5z", fill: "#e10600" }), svgEl("circle", { cx: "32", cy: "25", r: "7", fill: "#13285a" }));
    for (const cx of ["29.3", "34.7"]) s.append(svgEl("circle", { cx, cy: "23.5", r: "1.9", fill: "#fff" }));
    for (const cx of ["29.6", "35"]) s.append(svgEl("circle", { cx, cy: "23.8", r: ".9", fill: "#e10600" }));
    return s;
  };

  let host: HTMLElement | null = null;
  let root: HTMLElement, sp: HTMLElement, svg: SVGElement, thread: HTMLElement, ring: HTMLElement, hud: HTMLElement, toasts: HTMLElement, canvas: HTMLCanvasElement, ctx: CanvasRenderingContext2D | null;
  let pos = { x: Math.round(innerWidth * 0.72), y: 110 };
  const web: { x: number; y: number }[] = [];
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
    thread = el("div", "thread");
    ring = el("div", "ring");
    sp = el("div", "sp");
    svg = spiderSvg();
    sp.append(svg);
    hud = el("div", "hud");
    toasts = el("div", "toasts");
    root.append(canvas, thread, ring, sp, hud, toasts);
    shadow.append(root);
    document.documentElement.append(host);
    resize();
    place(pos.x, pos.y, false);
    renderHud();
    return true;
  }
  function resize(): void {
    if (!canvas) return;
    canvas.width = innerWidth * devicePixelRatio;
    canvas.height = innerHeight * devicePixelRatio;
    canvas.style.width = innerWidth + "px";
    canvas.style.height = innerHeight + "px";
    drawWeb();
  }
  function drawWeb(): void {
    if (!ctx) return;
    ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
    ctx.clearRect(0, 0, innerWidth, innerHeight);
    ctx.lineWidth = 1;
    for (let i = 1; i < web.length; i++) {
      const a = web[i - 1]!;
      const b = web[i]!;
      ctx.strokeStyle = `rgba(148,163,184,${0.15 + (0.45 * i) / web.length})`;
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.quadraticCurveTo((a.x + b.x) / 2, Math.max(a.y, b.y) + 30, b.x, b.y);
      ctx.stroke();
    }
    // A small radial web at the last spots it touched.
    for (const p of web.slice(-6)) {
      ctx.strokeStyle = "rgba(225,6,0,.22)";
      for (let k = 0; k < 6; k++) {
        const ang = (Math.PI * 2 * k) / 6;
        ctx.beginPath();
        ctx.moveTo(p.x, p.y);
        ctx.lineTo(p.x + Math.cos(ang) * 16, p.y + Math.sin(ang) * 16);
        ctx.stroke();
      }
    }
  }
  function place(x: number, y: number, animate = true): void {
    if (!sp) return;
    sp.style.transition = animate ? "" : "none";
    thread.style.transition = animate ? "" : "none";
    const dx = x - pos.x;
    pos = { x, y };
    sp.style.transform = `translate(${x}px, ${y}px)`;
    svg.style.transform = `rotate(${Math.max(-25, Math.min(25, dx / 12))}deg)`;
    thread.style.left = `${x}px`;
    thread.style.height = `${Math.max(0, y - 18)}px`;
  }
  function renderHud(): void {
    if (!hud) return;
    const s = hudState;
    const sev = s.sev || {};
    const fmt = (sec: number) => `${Math.floor(sec / 60)}:${String(Math.floor(sec % 60)).padStart(2, "0")}`;
    const head = el("div", "h");
    head.append(el("span", "dot", "●"), document.createTextNode(" SpiderNetra "), el("span", "chip", s.mode || "starting"));
    const stats = el("div", "stats");
    for (const [n, label] of [[s.pages || 0, "pages"], [s.actions || 0, "actions"], [fmt(s.elapsed || 0), "elapsed"]] as [string | number, string][]) {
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
    /** Walk to (x, y), ringing the target rectangle if given. */
    point(x: number, y: number, rect?: { x: number; y: number; w: number; h: number }) {
      if (!mount()) return;
      if (rect) {
        Object.assign(ring.style, { left: `${rect.x - 6}px`, top: `${rect.y - 6}px`, width: `${rect.w + 12}px`, height: `${rect.h + 12}px` });
        ring.classList.add("on");
      }
      sp.classList.add("walk");
      place(x, y);
      setTimeout(() => sp.classList.remove("walk"), 380);
      web.push({ x, y });
      if (web.length > 14) web.shift();
      drawWeb();
    },
    /** A click at (x, y). */
    tap(x: number, y: number) {
      if (!mount()) return;
      const r = el("div", "ripple");
      Object.assign(r.style, { left: `${x}px`, top: `${y}px` });
      root.append(r);
      setTimeout(() => r.remove(), 800);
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
