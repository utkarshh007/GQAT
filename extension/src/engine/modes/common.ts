// Helpers shared by the modes.
import { canonicalUrl, inScope } from "../scope.ts";
import type { Session } from "../session.ts";

/**
 * Makes sure there is a list of pages to work on. When explore did not run (or found little), does a quick link-only
 * crawl: open pages and read their links, without pressing anything.
 */
export async function knownPages(s: Session, want: number, deadline: number): Promise<string[]> {
  if (s.pages.size === 0 && inScope(s.currentUrl, s.cfg.scope)) await s.arrive();
  const budgetEnd = Math.min(deadline, Date.now() + (deadline - Date.now()) * 0.3);
  if (s.pages.size < want) {
    if (s.pages.size <= 1) {
      const info = await s.read();
      for (const l of info.raw.links) s.enqueue(l.href, { page: canonicalUrl(s.currentUrl), text: l.text });
    }
    while (s.pages.size < want && Date.now() < budgetEnd) {
      const next = s.queue.shift();
      if (!next) break;
      if (s.pages.has(next.key)) continue;
      if (!(await s.navigate(next.url, next.from ? [`Open ${next.from.page}`, `Click the link "${next.from.text}"`] : undefined))) continue;
      const info = await s.read();
      for (const l of info.raw.links) s.enqueue(l.href, { page: next.url, text: l.text });
    }
  }
  return [...s.pages].filter((p) => inScope(p, s.cfg.scope));
}

/** Visible body text, for before/after comparisons. */
export function bodyText(s: Session): Promise<string> {
  return s.evaluate<string>("(document.body && document.body.innerText || '').slice(0, 20000)").catch(() => "");
}
