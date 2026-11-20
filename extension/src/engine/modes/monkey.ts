// Monkey: seeded chaos. Random clicks, garbage input, key mashing, double clicks, back/forward/reload, resizes and
// scrolling, checking the page stays alive after every action. The same seed replays the same choices.
import { GARBAGE, MASH_KEYS, pick, rng } from "../inputs.ts";
import { canonicalUrl, inScope } from "../scope.ts";
import { type Session, shortUrl, withTimeout } from "../session.ts";
import { knownPages } from "./common.ts";

export type MonkeyMove = "click" | "type" | "keys" | "double" | "back" | "forward" | "reload" | "resize" | "scroll" | "jump";

const WEIGHTS: [MonkeyMove, number][] = [
  ["click", 34],
  ["type", 20],
  ["keys", 10],
  ["double", 6],
  ["back", 6],
  ["forward", 3],
  ["reload", 4],
  ["resize", 5],
  ["scroll", 6],
  ["jump", 6],
];

/** Picks the next move from the seeded generator (exported for tests: same seed, same sequence). */
export function nextMove(r: () => number): MonkeyMove {
  const total = WEIGHTS.reduce((a, [, w]) => a + w, 0);
  let x = r() * total;
  for (const [m, w] of WEIGHTS) {
    x -= w;
    if (x < 0) return m;
  }
  return "click";
}

export async function runMonkey(s: Session, deadline: number): Promise<void> {
  const r = rng(s.cfg.seed);
  const pages = await knownPages(s, 5, deadline);
  s.trailPrefix = [`Monkey test with seed ${s.cfg.seed} (run the monkey mode again with this seed to replay the same sequence)`];
  if (pages.length) await s.navigate(pages[0]!);
  let n = 0;
  try {
    while (Date.now() < deadline - 1000) {
      s.check();
      n++;
      if (!inScope(s.currentUrl, s.cfg.scope)) await s.ensureInScope(pick(r, pages.length ? pages : [s.lastInScopeUrl]));
      const move = nextMove(r);
      try {
        await s.capture(() => doMove(s, move, r, pages));
      } catch (e) {
        if ((e as Error).message === "run stopped") throw e;
      }
      await alive(s, n);
    }
  } finally {
    s.trailPrefix = [];
    await s.send("Emulation.clearDeviceMetricsOverride").catch(() => {});
  }
  s.say(`Monkey: ${n} moves with seed ${s.cfg.seed}.`);
}

async function doMove(s: Session, move: MonkeyMove, r: () => number, pages: string[]): Promise<void> {
  const info = await s.read();
  const safe = info.raw.controls.filter((c) => !info.riskyReasons.has(c.id) && !(c.tag === "a" && c.href && !inScope(c.href, s.cfg.scope)));
  const fields = safe.filter((c) => (c.tag === "input" && !["checkbox", "radio", "submit", "button", "file", "password", "image", "reset"].includes(c.inputType)) || c.tag === "textarea");
  switch (move) {
    case "click":
    case "double": {
      const c = safe.length ? pick(r, safe) : undefined;
      if (c) await s.click(c, false, { double: move === "double" });
      break;
    }
    case "type": {
      const f = fields.length ? pick(r, fields) : undefined;
      const text = pick(r, GARBAGE);
      if (f) {
        await s.type({ id: f.id, type: f.inputType, label: f.text, tag: f.tag }, text);
        if (r() < 0.4 && (await safeToPress(s, info.riskyReasons, "Enter"))) await s.key("Enter");
      }
      break;
    }
    case "keys": {
      const n = 2 + Math.floor(r() * 5);
      for (let i = 0; i < n; i++) {
        const k = pick(r, MASH_KEYS);
        // Re-read after each key: Tab moves focus, and Enter/Space would press whatever is focused.
        const now = k === "Enter" || k === "Space" ? (await s.read()).riskyReasons : info.riskyReasons;
        if (await safeToPress(s, now, k)) await s.key(k);
      }
      break;
    }
    case "back":
      await s.back();
      break;
    case "forward":
      await s.forward();
      break;
    case "reload":
      await s.reload();
      break;
    case "resize": {
      const w = pick(r, [320, 375, 414, 600, 768, 1024, 1280, 1600]);
      const h = pick(r, [480, 640, 800, 1000]);
      await s.resize(w, h);
      break;
    }
    case "scroll": {
      const y = Math.floor(r() * 3000);
      s.step(`Scroll to ${y}px`);
      await s.send("Input.dispatchMouseEvent", { type: "mouseWheel", x: 200, y: 200, deltaX: 0, deltaY: y - 1500 });
      s.actions++;
      break;
    }
    case "jump": {
      const p = pages.length ? pick(r, pages) : undefined;
      if (p && canonicalUrl(p) !== canonicalUrl(s.currentUrl)) await s.navigate(p);
      break;
    }
  }
  await s.settle(1500);
}

/** Whether the tab shows a page of the site (not the browser's error page after a failed load). */
async function onSitePage(s: Session): Promise<boolean> {
  const h = await s.send<{ currentIndex: number; entries: { url: string }[] }>("Page.getNavigationHistory").catch(() => null);
  const url = h?.entries[h.currentIndex]?.url ?? s.currentUrl;
  return /^https?:/i.test(url);
}

/** After every move: the page must answer, have a body with content and stay in scope. */
async function alive(s: Session, n: number): Promise<void> {
  let state: { ready: string; text: number; nodes: number } | null = null;
  const probe = () => withTimeout(s.evaluate<{ ready: string; text: number; nodes: number }>("({ ready: document.readyState, text: (document.body && document.body.innerText || '').trim().length, nodes: document.body ? document.body.getElementsByTagName('*').length : 0 })", 5000), 6000);
  try {
    state = await probe();
  } catch (e) {
    if ((e as Error).message === "run stopped") throw e;
    // Chrome's own "This site can't be reached" page, or a site that is down, is not the page freezing.
    if (s.unreachable || !(await onSitePage(s))) return;
    // A main thread busy for 5 s can recover; frozen means it still does not answer a moment later.
    await new Promise((r) => setTimeout(r, 2000));
    state = await probe().catch(() => null);
    if (!state) {
      if (s.unreachable || !(await onSitePage(s))) return;
      s.addFinding({ severity: "critical", kind: "page-hung", title: `Page stopped responding: ${shortUrl(s.currentUrl)}`, detail: `After monkey move ${n} the page did not answer twice in a row (5 s each, 2 s apart): its main thread is blocked (infinite loop or very heavy work).`, expectation: "Observe that the page freezes and stops responding to input." });
      await s.reload().catch(() => {});
      return;
    }
  }
  if (!(await onSitePage(s))) return;
  if (state && state.ready === "complete" && state.text === 0 && state.nodes < 3) {
    s.addFinding({ severity: "critical", kind: "blank-page", title: `Page went blank: ${shortUrl(s.currentUrl)}`, detail: `After monkey move ${n} the page shows nothing (white screen): the app probably crashed while rendering.`, expectation: "Observe the empty white page." });
    await s.reload().catch(() => {});
  }
}

/**
 * Enter and Space press the focused control (and Enter submits its form), so they are only sent when neither the
 * focused element nor its form's submit button is risky. Unknown buttons and links count as risky.
 */
export async function safeToPress(s: Session, risky: Map<string, string[]>, key: string): Promise<boolean> {
  if (key !== "Enter" && key !== "Space" && key !== " ") return true;
  const f = await s
    .evaluate<{ id: string; tag: string; submit: string; pressable: boolean } | null>(
      "(() => { const e = document.activeElement; if (!e || e === document.body) return null; const form = e.form || e.closest('form'); const sub = form && form.querySelector('button:not([type]), button[type=submit], input[type=submit]'); return { id: e.getAttribute('data-netras-id') || '', tag: e.tagName.toLowerCase(), submit: sub ? sub.getAttribute('data-netras-id') || '?' : '', pressable: /^(a|button|summary)$/i.test(e.tagName) || e.getAttribute('role') === 'button' || /^(submit|button|image|checkbox|radio)$/.test(e.type || '') }; })()",
    )
    .catch(() => null);
  if (!f) return true;
  if (f.id && risky.has(f.id)) return false;
  if (!f.id && f.pressable) return false;
  if (key === "Enter" && f.submit && (f.submit === "?" || risky.has(f.submit))) return false;
  return true;
}
