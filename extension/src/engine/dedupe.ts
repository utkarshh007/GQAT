// De-duplication of findings: the same problem seen many times (same kind, same page pattern, same message) is
// reported once, keeping the shortest steps to reproduce and a count.
import type { Finding, Severity } from "../shared/types.ts";
import { urlPattern } from "./scope.ts";

const RANK: Record<Severity, number> = { critical: 0, major: 1, minor: 2, info: 3 };

/** Normalises volatile parts of a message: numbers, ids, quoted long strings, line:column positions. */
export function normaliseMessage(s: string): string {
  return s
    .toLowerCase()
    .replace(/:\d+:\d+/g, ":L:C")
    .replace(/[0-9a-f]{8}-[0-9a-f-]{27,}/g, "<id>")
    .replace(/\d+/g, "N")
    .replace(/"[^"]{40,}"/g, '"<long>"')
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 200);
}

/** Two findings with the same key describe the same defect. Page-independent kinds (exceptions, API) ignore the page. */
export function findingKey(f: Pick<Finding, "kind" | "title" | "url">): string {
  const pageless = /^(js-exception|console-error|api-|server-error|stack-trace)/.test(f.kind);
  return `${f.kind}|${pageless ? "" : urlPattern(f.url)}|${normaliseMessage(f.title)}`;
}

/**
 * Defects that belong to a site's shared template, not to one page. A missing label, a contrast failure or a 404 on
 * a shared image is written once and shipped on every page, so reporting it once per page turns one thing to fix
 * into dozens of entries and buries the findings that differ. These are rolled up into a single finding that lists
 * the pages it was seen on.
 *
 * The list is deliberately an allow-list. Kinds where the page is the defect's identity — a dead link, a server
 * error, a form that crashes — must never be merged: each one is its own problem.
 */
const TEMPLATE_KINDS = new Set([
  "unlabelled-field",
  "low-contrast",
  "heading-order",
  "img-no-alt",
  "unnamed-control",
  "horizontal-overflow",
  "small-tap-target",
  "no-focus-outline",
  "overlap",
  "clipped-text",
  "layout-shift",
  "broken-resource",
  "missing-title",
  "no-viewport-meta",
  "missing-meta-description",
]);

/** The page's own path, as the titles write it, so it can be taken out before two findings are compared. */
function pagePath(url: string): string {
  try {
    const u = new URL(url);
    return u.pathname + u.search;
  } catch {
    return "";
  }
}

/**
 * The title with the page it was found on removed. These titles end in ": <page>", so only a trailing page is
 * taken off: a path in the middle of a title ("Broken image: /build/images/logo.svg returns 404") names the broken
 * thing, not the page, and two different broken files must stay two findings.
 */
function titleWithoutPage(title: string, url: string): string {
  const path = pagePath(url);
  for (const tail of [url, path].filter(Boolean)) {
    const at = title.lastIndexOf(tail);
    if (at > 0 && at + tail.length === title.length && /[\s:–—-]$/.test(title.slice(0, at))) {
      return title.slice(0, at).replace(/[\s:–—-]+$/, "").trim();
    }
  }
  return title;
}

/**
 * The identity of a template defect, with the page taken out: "4 image(s) without alt text: /a/b" and
 * "7 image(s) without alt text: /c/d" are one defect. What is left of the title still separates different defects
 * of the same kind — a 404 on one shared image is not a 404 on another, because that path is in the title too.
 */
function templateKey(f: Pick<Finding, "kind" | "title" | "url">): string | null {
  if (!TEMPLATE_KINDS.has(f.kind)) return null;
  return `${f.kind}|${normaliseMessage(titleWithoutPage(f.title, f.url))}`;
}

export type AddResult = { added: true; finding: Finding } | { added: false; existing: Finding };

export class FindingStore {
  private byKey = new Map<string, Finding>();
  private counts = new Map<string, number>();
  readonly list: Finding[] = [];

  add(f: Finding): AddResult {
    const key = findingKey(f);
    const existing = this.byKey.get(key);
    if (!existing) {
      this.byKey.set(key, f);
      this.counts.set(f.id, 1);
      this.list.push(f);
      return { added: true, finding: f };
    }
    this.counts.set(existing.id, (this.counts.get(existing.id) ?? 1) + 1);
    if (RANK[f.severity] < RANK[existing.severity]) existing.severity = f.severity;
    if (f.steps.length && (existing.steps.length === 0 || f.steps.length < existing.steps.length)) existing.steps = f.steps;
    if (!existing.screenshot && f.screenshot) existing.screenshot = f.screenshot;
    return { added: false, existing };
  }

  has(f: Pick<Finding, "kind" | "title" | "url">): boolean {
    return this.byKey.has(findingKey(f));
  }

  count(id: string): number {
    return this.counts.get(id) ?? 0;
  }

  /**
   * Findings sorted by severity: counted where the same one was seen repeatedly, and rolled up where one defect in
   * a shared template was found on many pages.
   */
  final(): Finding[] {
    const counted = [...this.list].map((f) => {
      const n = this.count(f.id);
      return n > 1 && !/seen \d+ times/.test(f.detail) ? { ...f, detail: `${f.detail} (seen ${n} times)` } : f;
    });
    return rollUpTemplateFindings(counted).sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.at.localeCompare(b.at));
  }
}

/**
 * One finding per template defect, listing the pages it appears on, instead of one finding per page.
 *
 * The kept finding is the most severe (then the earliest), so its screenshot and steps come from a real page. The
 * title loses the page it happened to be found on and gains the number of pages; the detail opens with the page
 * count and ends with the list, capped so a 200-page site does not produce a 200-line finding. A defect found on
 * only one page is left exactly as it was.
 */
export function rollUpTemplateFindings(findings: Finding[]): Finding[] {
  const groups = new Map<string, Finding[]>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key = templateKey(f);
    if (key === null) { out.push(f); continue; }
    const g = groups.get(key);
    if (g) g.push(f);
    else groups.set(key, [f]);
  }
  for (const group of groups.values()) {
    if (group.length === 1) { out.push(group[0]!); continue; }
    const sorted = [...group].sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.at.localeCompare(b.at));
    const lead = sorted[0]!;
    const pages = [...new Set(group.map((f) => f.url).filter(Boolean))];
    // The title described one page; it now describes the defect, and says how far it reaches.
    const title = titleWithoutPage(lead.title, lead.url) || lead.kind.replace(/-/g, " ");
    const shown = pages.slice(0, 12);
    const rest = pages.length - shown.length;
    out.push({
      ...lead,
      title: `${title} — on ${pages.length} pages`,
      detail:
        `Found on ${pages.length} of the pages tested, so it is almost certainly in a shared template or component rather than on one page: fixing it once should fix it everywhere. ` +
        `${lead.detail}\n\nPages affected:\n${shown.map((p) => `- ${p}`).join("\n")}${rest > 0 ? `\n- …and ${rest} more` : ""}`,
    });
  }
  return out;
}
