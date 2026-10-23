// Exploratory QA: visit every reachable in-scope page, press every safe control, follow links (in scope only) and
// record crashes, console errors, failed requests, error screens, dead links, controls that do nothing, slow pages.
import { validateAction } from "../brain.ts";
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
  await explorePage(s, first, undefined, deadline);
  while (Date.now() < deadline && s.pages.size < MAX_PAGES) {
    const next = s.queue.shift();
    if (!next) break;
    if (s.pages.has(next.url) && next.url !== first) continue;
    await explorePage(s, next.url, next.from, deadline);
  }
  // Goal-directed phase: let the brain (Netras service or local rules) pick actions while time remains.
  let idle = 0;
  while (Date.now() < deadline - 2000 && idle < 3) {
    s.check();
    await s.ensureInScope();
    const info = await s.read();
    const d = await s.decide(info, "Find defects: explore parts of the application not yet visited and press controls not yet tried.", deadline);
    if (d.action.kind === "done") {
      // Move to a random visited page and ask again; stop after a few pages with nothing new.
      idle++;
      const pages = [...s.pages];
      const target = pages[Math.floor(Math.random() * pages.length)];
      if (!target) break;
      await s.navigate(target);
      continue;
    }
    const invalid = validateAction(d.action, info.digest, s.cfg.scope);
    if (invalid) {
      s.say(`Brain suggestion refused: ${invalid}.`);
      idle++;
      continue;
    }
    idle = 0;
    s.trail = [`Open ${s.currentUrl}`];
    const outcome = await s.perform(d.action, info);
    await s.settle(2000);
    s.say(`Brain: ${d.reason} → ${outcome}`);
    if (!inScope(s.currentUrl, s.cfg.scope)) await s.ensureInScope();
    else await s.arrive();
  }
}

async function explorePage(s: Session, url: string, from: { page: string; text: string } | undefined, deadline: number): Promise<void> {
  s.check();
  const steps = from ? [`Open ${from.page}`, `Click the link "${from.text}"`] : [`Open ${url}`];
  if (canonicalUrl(s.currentUrl) !== url || from) {
    if (!(await s.navigate(url, steps))) return;
  } else s.trail = steps;
  if (!inScope(s.currentUrl, s.cfg.scope)) return;
  let info: PageInfo = await s.read();
  await s.judge(info);
  for (const l of info.raw.links) s.enqueue(l.href, { page: url, text: l.text || shortUrl(l.href) });

  const tried = new Set<string>();
  const sig = (c: RawControl) => `${c.tag}|${c.role}|${c.text}|${c.ariaLabel}|${c.elId}`;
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
      continue;
    }
    if (canonicalUrl(s.currentUrl) !== url) {
      if (!(await s.navigate(url))) return;
      info = await s.read();
      continue;
    }
    s.trail = [`Open ${url}`];
    pressed++;
    const before = await s.mutations().catch(() => 0);
    const urlBefore = s.currentUrl;
    const { result: clicked, w } = await s.capture(async () => {
      const ok = await s.click(c, false);
      if (ok) await s.settle(2500);
      return ok;
    });
    if (!clicked) continue;
    const moved = w.navigated || canonicalUrl(s.currentUrl) !== canonicalUrl(urlBefore);
    const after = moved ? before : await s.mutations().catch(() => before);
    const quiet = !moved && after === before && w.requests === 0 && w.exceptions.length === 0 && w.dialogs.length === 0 && w.popups.length === 0 && w.blocked.length === 0;
    if (quiet) {
      s.addFinding({
        severity: "minor",
        kind: "dead-control",
        title: `${capital(describeControl(c))} does nothing`,
        detail: `Pressing the ${describeControl(c)} on ${shortUrl(url)} caused no visible change, no navigation, no network request and no message. Either it is broken or it gives the user no feedback.`,
        expectation: "Observe that nothing happens: the page does not change, nothing loads and no message appears.",
      });
    }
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

function capital(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}
