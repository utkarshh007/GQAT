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

  /** Findings sorted by severity, with "seen N times" appended where it applies. */
  final(): Finding[] {
    return [...this.list]
      .map((f) => {
        const n = this.count(f.id);
        return n > 1 && !/seen \d+ times/.test(f.detail) ? { ...f, detail: `${f.detail} (seen ${n} times)` } : f;
      })
      .sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.at.localeCompare(b.at));
  }
}
