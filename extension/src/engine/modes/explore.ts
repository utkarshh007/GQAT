// Exploratory QA: visit every reachable in-scope page, press every safe control, follow links (in scope only) and
// record crashes, console errors, failed requests, error screens, dead links, controls that do nothing, slow pages.
import type { Action } from "../../shared/types.ts";
import { controlKey, validateAction } from "../brain.ts";
import { describeControl, type PageInfo, type RawControl } from "../digest.ts";
import { canonicalUrl, inScope } from "../scope.ts";
import { type Session, shortUrl } from "../session.ts";

const MAX_PAGES = 300;
const MAX_CONTROLS_PER_PAGE = 40;

/** Controls explore presses: buttons, tabs, menus, disclosure widgets, script links. Not fields, not form submits. */
export function isPressable(c: RawControl, pageUrl: string): boolean {
  if (c.submits) return false;
  if (c.tag === "a") {
    if (/^javascript:/i.test(c.href)) return true;
    try {
      const u = new URL(c.href);
      const p = new URL(pageUrl);
      return u.hash !== "" && u.origin + u.pathname + u.search === p.origin + p.pathname + p.search;
    } catch {
      return false;
    }
  }
  if (c.tag === "button") return true;
  if (c.tag === "input") return c.inputType === "button";
  if (c.tag === "summary") return true;
  if (["textbox", "combobox", "checkbox", "radio"].includes(c.role)) return false;
  if (["select", "textarea"].includes(c.tag)) return false;
  return ["button", "tab", "menuitem", "switch", "option", "link"].includes(c.role) || c.tag === "div" || c.tag === "span" || c.tag === "li" || c.tag === "img";
}

export async function runExplore(s: Session, deadline: number): Promise<void> {
  const first = canonicalUrl(s.currentUrl);
  await explorePage(s, first, s.currentUrl, undefined, deadline);
  while (Date.now() < deadline && s.pages.size < MAX_PAGES) {
    const next = s.queue.shift();
    if (!next) break;
    if (s.pages.has(next.key) && next.key !== first) continue;
    await explorePage(s, next.key, next.url, next.from, deadline);
  }
  // Goal-directed phase: let the brain (Netras service or local rules) pick actions while time remains. It moves on
  // step by step: a control is pressed once per page for the whole run (whatever the brain's short history says), and
  // the phase ends when several actions in a row reach nothing new, so the next mode gets the time.
  const pressed = new Map<string, Set<string>>();
  const seen = new Set<string>(s.pages);
  let idle = 0;
  let stale = 0;
  while (Date.now() < deadline - 2000 && idle < 3 && stale < GOAL_STALE_LIMIT) {
    s.check();
    await s.ensureInScope();
    const info = await s.read();
    const here = canonicalUrl(s.currentUrl);
    const d = await s.decide(info, "Find defects: explore parts of the application not yet visited and press controls not yet tried.", deadline);
    if (d.action.kind === "done") {
      // Prefer a page not explored yet; only then go back to a visited one and ask again.
      idle++;
      const fresh = nextUnvisited(s);
      const pages = [...s.pages].filter((p) => p !== here);
      const target = fresh ?? pages[Math.floor(Math.random() * pages.length)];
      if (!target) break;
      if (fresh) idle = 0;
      await s.navigate(target);
      continue;
    }
    const invalid = validateAction(d.action, info.digest, s.cfg.scope) ?? alreadyPressed(d.action, info, pressed.get(here));
    if (invalid) {
      s.say(`Brain suggestion refused: ${invalid}.`);
      idle++;
      continue;
    }
    idle = 0;
    if (d.action.kind === "click") {
      const id = d.action.target;
      const label = info.digest.controls.find((x) => x.id === id)?.text;
      if (label) pressed.set(here, (pressed.get(here) ?? new Set<string>()).add(controlKey(label)));
    }
    s.trail = [`Open ${s.currentUrl}`];
    const pagesBefore = s.pages.size;
    const outcome = await s.perform(d.action, info);
    await s.settle(2000);
    s.say(`Brain: ${d.reason} → ${outcome}`);
    if (!inScope(s.currentUrl, s.cfg.scope)) await s.ensureInScope();
    else await s.arrive();
    // Progress means reaching a page never seen before; a toggle or a revisit is not progress.
    const now = canonicalUrl(s.currentUrl);
    if (s.pages.size > pagesBefore || !seen.has(now)) stale = 0;
    else stale++;
    seen.add(now);
  }
  if (stale >= GOAL_STALE_LIMIT) s.say(`Explore: ${GOAL_STALE_LIMIT} actions in a row reached nothing new; moving on.`);
}

/** Actions in a row that reach nothing new before the goal-directed phase ends. */
const GOAL_STALE_LIMIT = 12;

/** A queued in-scope page the run has not explored yet. */
function nextUnvisited(s: Session): string | undefined {
  while (s.queue.length) {
    const next = s.queue.shift()!;
    if (!s.pages.has(next.key) && inScope(next.key, s.cfg.scope)) return next.url;
  }
  return undefined;
}

/** Refuses a click on a control this run already pressed on this page (by label, so both states of a toggle count). */
function alreadyPressed(a: Action, info: PageInfo, done: Set<string> | undefined): string | null {
  if (a.kind !== "click" || !done) return null;
  const label = info.digest.controls.find((x) => x.id === a.target)?.text;
  return label && done.has(controlKey(label)) ? `"${label}" was already pressed on this page` : null;
}

/** Pages already explored in this run (by the URL the browser really showed, after redirects). */
const exploredBy = new WeakMap<Session, Set<string>>();

/** `url` identifies the page (canonical); `navTo` is the address actually opened, as the site wrote it. */
async function explorePage(s: Session, url: string, navTo: string, from: { page: string; text: string } | undefined, deadline: number): Promise<void> {
  s.check();
  const explored = exploredBy.get(s) ?? new Set<string>();
  exploredBy.set(s, explored);
  const steps = from ? [`Open ${from.page}`, `Click the link "${from.text}"`] : [`Open ${navTo}`];
  if (canonicalUrl(s.currentUrl) !== url || from) {
    if (!(await s.navigate(navTo, steps))) return;
  } else s.trail = steps;
  if (!inScope(s.currentUrl, s.cfg.scope)) return;
  // A link that redirects (e.g. /go?next=/gallery.html) lands on another page: work on that page, once.
  const real = canonicalUrl(s.currentUrl);
  if (real !== url) {
    if (explored.has(real)) return;
    url = real;
  }
  explored.add(url);
  let info: PageInfo = await s.read();
  await s.judge(info);
  for (const l of info.raw.links) s.enqueue(l.href, { page: url, text: l.text || shortUrl(l.href) });

  const tried = new Set<string>();
  // Both states of a toggle ("Collapse sidebar" / "Expand sidebar") are one control.
  const sig = (c: RawControl) => `${c.tag}|${c.role}|${controlKey(c.text)}|${controlKey(c.ariaLabel)}|${c.elId}`;
  let pressed = 0;
  for (let i = 0; i < 400 && pressed < MAX_CONTROLS_PER_PAGE; i++) {
    if (Date.now() > deadline) return;
    s.check();
    const c = info.raw.controls.find((x) => !tried.has(sig(x)) && isPressable(x, url));
    if (!c) break;
    tried.add(sig(c));
    const reasons = info.riskyReasons.get(c.id);
    if (reasons) {
      s.skippedRisky.add(`${describeControl(c)} on ${shortUrl(url)} (${reasons.join(", ")})`);
      s.recordButton(url, describeControl(c), "skipped-risky");
      continue;
    }
    if (canonicalUrl(s.currentUrl) !== url) {
      if (!(await s.navigate(url))) return;
      info = await s.read();
      continue;
    }
    pressed++;
    const r = await pressAndJudge(s, c, url);
    if (!r.clicked) continue;
    const { moved, before, after } = r;
    if (moved) {
      if (inScope(s.currentUrl, s.cfg.scope)) {
        await s.arrive();
        s.enqueue(s.currentUrl, { page: url, text: c.text || describeControl(c) });
      }
      if (!(await s.navigate(url))) return;
      info = await s.read();
    } else if (after !== before) {
      // The page changed (menu, tab, dialog…): new controls may have appeared.
      info = await s.read();
      const open = await s.evaluate<boolean>("!!Array.from(document.querySelectorAll('dialog[open],[role=dialog],[aria-modal=true]')).find(e => e.getBoundingClientRect().width > 0)").catch(() => false);
      if (open && info.raw.controls.filter((x) => isPressable(x, url) && !tried.has(sig(x))).length === 0) await s.key("Escape");
    }
  }
}

/**
 * Presses one control with a real click and judges the effect: a button that does nothing is a dead control, one
 * that throws or makes the server fail is a broken button. Records the outcome for the button coverage table.
 */
export async function pressAndJudge(s: Session, c: RawControl, url: string): Promise<{ clicked: boolean; moved: boolean; before: number; after: number }> {
  s.trail = [`Open ${url}`];
  const before = await s.mutations().catch(() => 0);
  const urlBefore = s.currentUrl;
  await s.evaluate(NATIVE_HOOKS).catch(() => undefined);
  const { result: clicked, w } = await s.capture(async () => {
    const ok = await s.click(c, false);
    if (ok) await s.settle(2500);
    return ok;
  });
  if (!clicked) return { clicked, moved: false, before, after: before };
  const label = describeControl(c);
  const moved = w.navigated || canonicalUrl(s.currentUrl) !== canonicalUrl(urlBefore);
  const after = moved ? before : await s.mutations().catch(() => before);
  let quiet = !moved && after === before && w.requests === 0 && w.exceptions.length === 0 && w.dialogs.length === 0 && w.popups.length === 0 && w.blocked.length === 0;
  // Printing, copying and downloading happen outside the page (a print dialog the spider's tab does not show, the
  // clipboard, a file): they leave no trace in the DOM, so count them from the hooks.
  if (quiet && (await s.evaluate<number>("window.__netrasNative || 0").catch(() => 0)) > 0) quiet = false;
  if (quiet && (await liveSelected(s, c.id))) {
    // Pressing the option that is already chosen (a selected tab, filter or toggle) rightly changes nothing.
    s.recordButton(url, label, "worked");
    return { clicked, moved, before, after };
  }
  if (quiet && (await liveDisabled(s, c.id))) {
    // It looked enabled but is not (disabled by its form or state): pressing it should do nothing.
    s.recordButton(url, label, "disabled");
    return { clicked, moved, before, after };
  }
  if (quiet) {
    // One more press before calling it dead: some controls ignore a click that lands mid-transition.
    const again = await s.capture(async () => {
      const ok = await s.click(c, false);
      if (ok) await s.settle(2500);
      return ok;
    });
    const after2 = await s.mutations().catch(() => after);
    if (again.result && (again.w.navigated || after2 !== after || again.w.requests > 0 || again.w.dialogs.length > 0 || again.w.popups.length > 0 || (await s.evaluate<number>("window.__netrasNative || 0").catch(() => 0)) > 0)) quiet = false;
  }
  const fivexx = w.statuses.filter((x) => x >= 500);
  // Only the site's own new exceptions mean the button failed. A tag manager or chat widget throwing while the
  // button was pressed is not the button's doing, and blaming it reports every button on the page as broken.
  const broke = w.ownExceptions;
  if (broke.length || fivexx.length) {
    s.recordButton(url, label, "error");
    const what = broke.length ? `a JavaScript error: ${broke[0]}` : `a server error (HTTP ${fivexx[0]})`;
    s.addFinding({
      severity: "major",
      kind: "button-error",
      title: `${capital(label)} on ${shortUrl(url)} fails with ${broke.length ? "a JavaScript error" : `HTTP ${fivexx[0]}`}`,
      detail: `Pressing the ${label} on ${shortUrl(url)} caused ${what}.${broke.length > 1 ? ` (${broke.length} errors in total.)` : ""}`,
      focus: `[data-netras-id="${c.id}"]`,
      expectation: broke.length ? `Observe the error "${broke[0]!.slice(0, 120)}" in DevTools > Console.` : `Observe the failed request (HTTP ${fivexx[0]}) in DevTools > Network.`,
    });
  } else if (quiet) {
    s.recordButton(url, label, "no-effect");
    s.addFinding({
      severity: "minor",
      kind: "dead-control",
      title: `${capital(label)} does nothing`,
      detail: `Pressing the ${label} on ${shortUrl(url)} caused no visible change, no navigation, no network request and no message. Either it is broken or it gives the user no feedback.`,
      focus: `[data-netras-id="${c.id}"]`,
      expectation: "Observe that nothing happens: the page does not change, nothing loads and no message appears.",
    });
  } else s.recordButton(url, label, "worked");
  return { clicked, moved, before, after };
}

/** Counts actions that leave the page (print, copy, file download) in window.__netrasNative. Printing is swallowed so
 * a native print dialog cannot block the scan. Installed once per document. */
const NATIVE_HOOKS = `(() => {
  if (window.__netrasHooks) { window.__netrasNative = 0; return; }
  window.__netrasHooks = true;
  window.__netrasNative = 0;
  const bump = () => { window.__netrasNative = (window.__netrasNative || 0) + 1; };
  window.print = () => bump();
  try { const c = navigator.clipboard; if (c) { const w = c.writeText && c.writeText.bind(c); c.writeText = (t) => { bump(); return w ? w(t).catch(() => undefined) : Promise.resolve(); }; } } catch {}
  document.addEventListener('copy', bump, true);
  const click = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function () { if (this.hasAttribute('download') || /^blob:|^data:/.test(this.href)) bump(); return click.call(this); };
})()`;

/** Whether the control is disabled right now, including through a disabled fieldset, aria-disabled or inert. */
async function liveDisabled(s: Session, id: string): Promise<boolean> {
  return s
    .evaluate<boolean>(`(() => { const el = document.querySelector('[data-netras-id="${id}"]'); return !!el && (el.matches(':disabled') || !!el.closest('[aria-disabled="true"], [inert]')); })()`)
    .catch(() => false);
}

/** Whether the control is the currently chosen option: pressed, selected, checked or marked current. */
async function liveSelected(s: Session, id: string): Promise<boolean> {
  return s
    .evaluate<boolean>(`(() => { const el = document.querySelector('[data-netras-id="${id}"]'); return !!el && (el.matches('[aria-pressed="true"], [aria-selected="true"], [aria-checked="true"], [aria-current]:not([aria-current="false"])')); })()`)
    .catch(() => false);
}

function capital(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}
