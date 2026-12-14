// UI/UX: per page at desktop, tablet and phone sizes: horizontal overflow, overlapping or clipped text, small tap
// targets, images without alt text, unlabelled fields and buttons, low contrast, missing focus outlines, heading
// order and layout shift.
import type { Severity } from "../../shared/types.ts";
import { SIZES } from "../inputs.ts";
import { type Session, shortUrl } from "../session.ts";
import { knownPages } from "./common.ts";

/** `mark`: the issue's first example carries data-netras-mark="… <mark> …" in the page, so its screenshot can show it. */
export type UiIssue = { kind: string; severity: Severity; title: string; detail: string; examples: string[]; mark?: string };

/** The CSS selector for the element an issue marked (see UI_AUDIT). */
export const markSelector = (mark: string) => `[data-netras-mark~="${mark}"]`;

type SizeName = keyof typeof SIZES;

/** Runs inside the page. Self-contained. `full` adds the size-independent checks (alt, labels, contrast, headings…). */
export function UI_AUDIT(size: string, full: boolean): UiIssue[] {
  const out: UiIssue[] = [];
  const W = innerWidth;
  // Marks from an earlier pass (another window size) would point a screenshot at the wrong element.
  for (const e of Array.from(document.querySelectorAll("[data-netras-mark]"))) e.removeAttribute("data-netras-mark");
  const push = (issue: UiIssue, el?: Element | null) => {
    if (el) {
      const marks = (el.getAttribute("data-netras-mark") || "").split(" ").filter(Boolean);
      el.setAttribute("data-netras-mark", [...marks, issue.kind].join(" "));
      issue.mark = issue.kind;
    }
    out.push(issue);
  };
  const vis = (e: Element) => {
    const r = e.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const cs = getComputedStyle(e);
    return cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0.05;
  };
  const desc = (e: Element) => {
    const t = e.tagName.toLowerCase();
    const id = e.id ? "#" + e.id : "";
    const cls = typeof (e as HTMLElement).className === "string" && (e as HTMLElement).className.trim() ? "." + (e as HTMLElement).className.trim().split(/\s+/).slice(0, 2).join(".") : "";
    const txt = ((e as HTMLElement).innerText || e.getAttribute("aria-label") || e.getAttribute("src") || "").replace(/\s+/g, " ").trim().slice(0, 40);
    return `${t}${id}${cls}${txt ? ` "${txt}"` : ""}`;
  };
  const inScroller = (e: Element) => {
    for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) {
      const o = getComputedStyle(p).overflowX;
      if (o === "auto" || o === "scroll" || o === "hidden" || o === "clip") return true;
    }
    return false;
  };
  const all = Array.from(document.querySelectorAll("body *"));
  // Horizontal overflow.
  const sw = document.documentElement.scrollWidth;
  if (sw > W + 1) {
    const wide = all.filter((e) => vis(e) && e.getBoundingClientRect().right > W + 1 && !inScroller(e));
    const roots = wide.filter((e) => !wide.some((o) => o !== e && o.contains(e) && o.getBoundingClientRect().right >= e.getBoundingClientRect().right)).slice(0, 3);
    push({ kind: "horizontal-overflow", severity: size === "desktop" ? "minor" : "major", title: `Page is wider than the screen at ${size} size (${sw}px content in a ${W}px window)`, detail: `The page scrolls sideways at ${W}px wide: content is ${sw}px wide. Users must scroll horizontally to see it.`, examples: roots.map((e) => `${desc(e)} ends at ${Math.round(e.getBoundingClientRect().right)}px`) }, roots[0]);
  }
  // Text hidden on purpose for screen readers ("sr-only", "visually-hidden": a 1px box clipped to nothing), itself or
  // through an ancestor. A focusable skip link is like this until it gets focus.
  const srOnly = (e: Element) => {
    for (let p: Element | null = e; p && p !== document.body; p = p.parentElement) {
      const r = p.getBoundingClientRect();
      const cs = getComputedStyle(p);
      if (r.width <= 2 && r.height <= 2 && cs.overflow !== "visible") return true;
      if (/rect\(0(px)?,? 0(px)?,? 0(px)?,? 0(px)?\)/.test(cs.clip) || /inset\(50%\)/.test(cs.clipPath)) return true;
    }
    return false;
  };
  // Clipped text (text cut off by overflow hidden/ellipsis).
  const clipped = all.filter((e) => {
    if (!vis(e) || !(e as HTMLElement).innerText || srOnly(e)) return false;
    // A collapsed row that expands to show everything (a disclosure button or <summary>) is meant to be one line.
    if (e.closest('[aria-expanded="false"], details:not([open]) > summary')) return false;
    const cs = getComputedStyle(e);
    if (cs.overflowX !== "hidden" && cs.overflow !== "hidden" && cs.textOverflow !== "ellipsis") return false;
    // Shortened on purpose with a visible "…" (text-overflow: ellipsis, line-clamp) is a design choice: the reader
    // sees that there is more. Only text that just stops, with no sign of it, is cut off.
    if (cs.textOverflow === "ellipsis" || (cs.getPropertyValue("-webkit-line-clamp") || "none") !== "none") return false;
    const he = e as HTMLElement;
    return he.scrollWidth > he.clientWidth + 2 && he.children.length === 0;
  });
  if (clipped.length) push({ kind: "clipped-text", severity: "minor", title: `Text is cut off at ${size} size`, detail: `${clipped.length} element(s) hide part of their text.`, examples: clipped.slice(0, 3).map(desc) }, clipped[0]);
  // Small tap targets on touch sizes.
  const interactive = Array.from(document.querySelectorAll("a[href], button, input:not([type=hidden]), select, textarea, [role=button], [onclick]")).filter(vis);
  if (size === "phone") {
    const small = interactive.filter((e) => {
      const r = e.getBoundingClientRect();
      // Links inside a sentence are exempt (WCAG 2.5.8 "inline" exception).
      if (e.tagName === "A" && e.parentElement && (e.parentElement.innerText || "").length > (e as HTMLElement).innerText.length + 20) return false;
      if (r.width >= 24 && r.height >= 24) return false;
      // WCAG 2.5.8 spacing exception: an undersized target passes when a 24px circle on its centre touches no other
      // target, because a finger can't hit the wrong one.
      const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
      return interactive.some((o) => {
        if (o === e || o.contains(e) || e.contains(o)) return false;
        const b = o.getBoundingClientRect();
        const dx = Math.max(b.left - cx, 0, cx - b.right), dy = Math.max(b.top - cy, 0, cy - b.bottom);
        return Math.hypot(dx, dy) < 12;
      });
    });
    if (small.length) push({ kind: "small-tap-target", severity: "minor", title: "Tap targets smaller than 24×24 px on phones", detail: `${small.length} control(s) are too small to tap reliably (WCAG 2.2 target size).`, examples: small.slice(0, 4).map((e) => `${desc(e)} ${Math.round(e.getBoundingClientRect().width)}×${Math.round(e.getBoundingClientRect().height)}`) }, small[0]);
  }
  // Overlapping controls. Only what the user can see counts: a control's box is cut by every ancestor that clips
  // (a sidebar's scroll area hides the items scrolled out of it), and floating controls (fixed or sticky, like a chat
  // or "back to top" button) sit over the content by design. Where the overlap is on screen, the browser must also
  // draw one of the two on top there; if something else is drawn there, neither is visible at that spot.
  type Box = { l: number; t: number; r: number; b: number };
  const shown = (e: Element): Box | null => {
    const o = e.getBoundingClientRect();
    const box = { l: o.left, t: o.top, r: o.right, b: o.bottom };
    for (let p = e.parentElement; p && p !== document.documentElement; p = p.parentElement) {
      const cs = getComputedStyle(p);
      if (cs.overflowX !== "visible" || cs.overflowY !== "visible") {
        const pr = p.getBoundingClientRect();
        box.l = Math.max(box.l, pr.left);
        box.t = Math.max(box.t, pr.top);
        box.r = Math.min(box.r, pr.right);
        box.b = Math.min(box.b, pr.bottom);
      }
      if (cs.position === "fixed") break;
    }
    return box.r - box.l >= 1 && box.b - box.t >= 1 ? box : null;
  };
  const floating = (e: Element) => {
    for (let p: Element | null = e; p && p !== document.body; p = p.parentElement) {
      const pos = getComputedStyle(p).position;
      if (pos === "fixed" || pos === "sticky") return true;
    }
    return false;
  };
  const boxes = interactive
    .slice(0, 120)
    .filter((e) => !floating(e))
    .map((e) => ({ e, r: shown(e) }))
    .filter((x): x is { e: Element; r: Box } => !!x.r);
  const overlaps: string[] = [];
  let firstOverlap: Element | null = null;
  for (let i = 0; i < boxes.length && overlaps.length < 3; i++) {
    for (let j = i + 1; j < boxes.length; j++) {
      const a = boxes[i]!, b = boxes[j]!;
      if (a.e.contains(b.e) || b.e.contains(a.e)) continue;
      const l = Math.max(a.r.l, b.r.l), t = Math.max(a.r.t, b.r.t), r = Math.min(a.r.r, b.r.r), btm = Math.min(a.r.b, b.r.b);
      const x = Math.max(0, r - l), y = Math.max(0, btm - t);
      const area = Math.min((a.r.r - a.r.l) * (a.r.b - a.r.t), (b.r.r - b.r.l) * (b.r.b - b.r.t));
      if (!(area > 0 && (x * y) / area > 0.3)) continue;
      const cx = (l + r) / 2, cy = (t + btm) / 2;
      if (cx >= 0 && cy >= 0 && cx < innerWidth && cy < innerHeight) {
        const top = document.elementFromPoint(cx, cy);
        if (!top || !(a.e.contains(top) || b.e.contains(top))) continue;
      }
      overlaps.push(`${desc(a.e)} overlaps ${desc(b.e)}`);
      firstOverlap ??= a.e;
      break;
    }
  }
  if (overlaps.length) push({ kind: "overlap", severity: "minor", title: `Controls overlap at ${size} size`, detail: "Some controls sit on top of each other, so one hides or steals clicks from the other.", examples: overlaps }, firstOverlap);
  if (!full) return out;
  // Images without alt text.
  const noAlt = Array.from(document.querySelectorAll("img")).filter((i) => !i.hasAttribute("alt") && i.getAttribute("role") !== "presentation" && i.getAttribute("aria-hidden") !== "true");
  if (noAlt.length) push({ kind: "img-no-alt", severity: "minor", title: `${noAlt.length} image(s) without alt text`, detail: "Images need an alt attribute (empty for decorative images) so screen-reader users know what they show.", examples: noAlt.slice(0, 4).map((i) => i.getAttribute("src") || desc(i)) }, noAlt.find(vis));
  // Unlabelled fields.
  const unl = Array.from(document.querySelectorAll("input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]):not([type=image]), select, textarea")).filter((i) => {
    if (!vis(i) && (i as HTMLInputElement).type !== "checkbox") return false;
    const inp = i as HTMLInputElement;
    return !(i.getAttribute("aria-label") || i.getAttribute("aria-labelledby") || (inp.labels && inp.labels.length && Array.from(inp.labels).some((l) => (l.textContent || "").trim())) || i.getAttribute("title"));
  });
  if (unl.length) push({ kind: "unlabelled-field", severity: "minor", title: `${unl.length} form field(s) without a label`, detail: "Fields need a visible <label> (or aria-label) so everyone, including screen-reader users, knows what to enter. A placeholder is not a label.", examples: unl.slice(0, 4).map((i) => `${i.tagName.toLowerCase()}[type=${(i as HTMLInputElement).type || ""}]${i.getAttribute("name") ? `[name=${i.getAttribute("name")}]` : ""}${i.getAttribute("placeholder") ? ` placeholder "${i.getAttribute("placeholder")}"` : ""}`) }, unl.find(vis));
  // Buttons and links without an accessible name.
  const unnamed = interactive.filter((e) => /^(A|BUTTON)$/.test(e.tagName) || e.getAttribute("role") === "button").filter((e) => !((e as HTMLElement).innerText || "").trim() && !e.getAttribute("aria-label") && !e.getAttribute("aria-labelledby") && !e.getAttribute("title") && !e.querySelector("img[alt]:not([alt='']),svg[aria-label],title"));
  if (unnamed.length) push({ kind: "unnamed-control", severity: "minor", title: `${unnamed.length} button(s) or link(s) without an accessible name`, detail: "Controls need text or an aria-label so screen readers can announce them.", examples: unnamed.slice(0, 4).map((e) => e.outerHTML.slice(0, 100)) }, unnamed[0]);
  // Contrast.
  const parse = (c: string) => {
    const m = c.match(/rgba?\(([^)]+)\)/);
    if (!m) return null;
    const p = m[1]!.split(/[ ,/]+/).filter(Boolean).map(Number);
    return { r: p[0]!, g: p[1]!, b: p[2]!, a: p[3] === undefined ? 1 : p[3] };
  };
  const lum = (c: { r: number; g: number; b: number }) => {
    const f = (v: number) => {
      v /= 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b);
  };
  const bgOf = (e: Element) => {
    for (let p: Element | null = e; p; p = p.parentElement) {
      const cs = getComputedStyle(p);
      if (cs.backgroundImage && cs.backgroundImage !== "none") return null;
      const c = parse(cs.backgroundColor);
      if (c && c.a > 0.9) return c;
    }
    return { r: 255, g: 255, b: 255, a: 1 };
  };
  const low: string[] = [];
  let firstLow: Element | null = null;
  let checked = 0;
  for (const e of all) {
    if (checked > 400 || low.length >= 4) break;
    if (!Array.from(e.childNodes).some((n) => n.nodeType === 3 && (n.textContent || "").trim().length > 1) || !vis(e)) continue;
    // WCAG 1.4.3 exempts inactive (disabled) controls: their faded look tells the user they can't be used yet.
    if (e.closest(':disabled, [aria-disabled="true"], [inert]')) continue;
    checked++;
    const cs = getComputedStyle(e);
    const fg = parse(cs.color);
    const bg = bgOf(e);
    if (!fg || !bg || fg.a < 0.5) continue;
    const l1 = lum(fg), l2 = lum(bg);
    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    const large = parseFloat(cs.fontSize) >= 24 || (parseFloat(cs.fontSize) >= 18.66 && Number(cs.fontWeight) >= 700);
    if (ratio < (large ? 3 : 4.5)) {
      low.push(`${desc(e)} contrast ${ratio.toFixed(2)}:1`);
      firstLow ??= e;
    }
  }
  if (low.length) push({ kind: "low-contrast", severity: "minor", title: "Text with low colour contrast", detail: "Some text does not meet WCAG AA contrast (4.5:1, or 3:1 for large text), which makes it hard to read.", examples: low }, firstLow);
  // Headings.
  const hs = Array.from(document.querySelectorAll("h1,h2,h3,h4,h5,h6")).filter(vis).map((h) => Number(h.tagName[1]));
  if (!hs.includes(1)) out.push({ kind: "heading-order", severity: "minor", title: "Page has no top-level heading (h1)", detail: "Every page should have one h1 that says what the page is.", examples: [] });
  const skips: string[] = [];
  for (let i = 1; i < hs.length; i++) if (hs[i]! > hs[i - 1]! + 1) skips.push(`h${hs[i - 1]} → h${hs[i]}`);
  if (skips.length) out.push({ kind: "heading-order", severity: "minor", title: "Heading levels are skipped", detail: "Headings jump levels, which confuses screen-reader navigation.", examples: skips.slice(0, 3) });
  if (!document.documentElement.getAttribute("lang")) out.push({ kind: "missing-lang", severity: "minor", title: "Page language is not declared", detail: 'The <html> element has no lang attribute, so screen readers may use the wrong pronunciation.', examples: [] });
  if (!document.querySelector('meta[name="viewport"]')) out.push({ kind: "no-viewport-meta", severity: "minor", title: "Page has no mobile viewport tag", detail: 'Without <meta name="viewport" content="width=device-width, initial-scale=1"> phones render the page zoomed out.', examples: [] });
  const cls = (window as unknown as { __netrasCls?: number }).__netrasCls || 0;
  if (cls > 0.1) out.push({ kind: "layout-shift", severity: "minor", title: `Layout shifts while loading (CLS ${cls.toFixed(2)})`, detail: "Content moves after it appears (cumulative layout shift above 0.1), so users mis-click.", examples: [] });
  return out;
}

export async function runUi(s: Session, deadline: number): Promise<void> {
  // One page per path: "/dashboard?tour=1" lays out like "/dashboard", and the URLs the spider built with test input
  // are not pages of the site.
  const paths = new Set<string>();
  const pages = (await knownPages(s, 10, deadline))
    .filter((p) => {
      const key = new URL(p).origin + new URL(p).pathname;
      if (paths.has(key) || s.isCrafted(p)) return false;
      paths.add(key);
      return true;
    })
    .slice(0, 25);
  const perPage = Math.max(4000, (deadline - Date.now()) / Math.max(1, pages.length));
  for (const page of pages) {
    if (Date.now() > deadline - 2000) break;
    const pageEnd = Date.now() + perPage;
    if (!(await s.navigate(page))) continue;
    for (const size of ["desktop", "tablet", "phone"] as SizeName[]) {
      if (Date.now() > Math.min(deadline, pageEnd + 4000)) break;
      const d = SIZES[size];
      s.trail = [`Open ${page}`];
      await s.resize(d.width, d.height, size);
      await s.sleep(300);
      const issues = await s.call(UI_AUDIT, size, size === "desktop").catch(() => [] as UiIssue[]);
      for (const i of issues) {
        s.addFinding({
          severity: i.severity,
          kind: i.kind,
          title: `${i.title}: ${shortUrl(page)}`,
          detail: `${i.detail}${i.examples.length ? " Examples: " + i.examples.join("; ") + "." : ""}`,
          url: page,
          steps: [`Open ${page}`, ...(size === "desktop" && i.kind !== "horizontal-overflow" ? [] : [`Resize the browser window to ${d.width}×${d.height} (${size})`]), `Observe: ${i.detail}${i.examples[0] ? ` For example ${i.examples[0]}.` : ""}`],
          screenshot: i.severity !== "minor" || i.kind === "horizontal-overflow" || !!i.mark,
          ...(i.mark ? { focus: markSelector(i.mark) } : {}),
        });
      }
      // The shots scroll to the elements they show: let them finish before the page is tabbed through or resized.
      await s.shotsTaken();
      if (size === "desktop") await focusCheck(s, page);
    }
    await s.send("Emulation.clearDeviceMetricsOverride").catch(() => {});
  }
}

/** Tabs through the first controls with real key presses and compares each focused style with its resting style. */
async function focusCheck(s: Session, page: string): Promise<void> {
  await s.evaluate("(() => { document.activeElement && document.activeElement.blur && document.activeElement.blur(); window.scrollTo(0, 0); })()");
  const seen: { id: string; style: string }[] = [];
  for (let i = 0; i < 12; i++) {
    await s.key("Tab");
    const r = await s.evaluate<{ id: string; style: string } | null>(`(() => {
      const e = document.activeElement; if (!e || e === document.body) return null;
      if (!e.getAttribute('data-netras-focus')) e.setAttribute('data-netras-focus', 'f' + Math.random().toString(36).slice(2, 8));
      const cs = getComputedStyle(e);
      return { id: e.getAttribute('data-netras-focus'), style: [cs.outlineStyle, cs.outlineWidth, cs.outlineColor, cs.boxShadow, cs.borderColor, cs.backgroundColor, cs.textDecorationLine, cs.color].join('|') };
    })()`);
    if (!r || seen.some((x) => x.id === r.id)) continue;
    seen.push(r);
  }
  if (!seen.length) return;
  await s.evaluate("document.activeElement && document.activeElement.blur && document.activeElement.blur()");
  const none: string[] = [];
  for (const f of seen) {
    const rest = await s.evaluate<{ style: string; d: string } | null>(`(() => { const e = document.querySelector('[data-netras-focus="${f.id}"]'); if (!e) return null; const cs = getComputedStyle(e); return { style: [cs.outlineStyle, cs.outlineWidth, cs.outlineColor, cs.boxShadow, cs.borderColor, cs.backgroundColor, cs.textDecorationLine, cs.color].join('|'), d: e.tagName.toLowerCase() + ' "' + (e.innerText || e.getAttribute('aria-label') || e.getAttribute('name') || '').trim().slice(0, 30) + '"' }; })()`);
    if (rest && rest.style === f.style) none.push(rest.d);
  }
  s.trail = [`Open ${page}`];
  if (none.length) {
    s.addFinding({ severity: "minor", kind: "no-focus-outline", title: `Keyboard focus is invisible on ${none.length} control(s): ${shortUrl(page)}`, detail: `When tabbing with the keyboard these controls show no focus indicator: ${none.slice(0, 4).join(", ")}.`, url: page, steps: [`Open ${page}`, "Press Tab repeatedly", `Observe that focus on ${none[0]} is not visible.`], screenshot: false });
  }
}
