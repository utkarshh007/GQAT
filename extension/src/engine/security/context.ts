// The capabilities a WSTG security test is given. A SecTest only touches this object, never the Session directly, so
// tests stay small, safe and independent. Everything here respects scope, the safety level and the 4-req/s pace, and
// every finding raised through `finding()` captures an evidence screenshot of the exploited/affected page.
import type { Account, Severity } from "../../shared/types.ts";
import type { PageSnap } from "../pagesnap.ts";
import { AUDIT_SNAPSHOT } from "../pagesnap.ts";
import { hashParamNames, JWT_VALUE, paramNames, REDIRECT_PARAM, STORAGE_KEY, withParam } from "../probes.ts";
import { canonicalUrl, inScope } from "../scope.ts";
import { type ProbeOptions, type ProbeResult, type Session, shortUrl } from "../session.ts";

/** A place a value flows into: a URL query parameter, reached via a link or a GET form. */
export type ParamTarget = { url: string; param: string; via: string };

export class SecCtx {
  readonly s: Session;
  readonly root: string;
  readonly snaps: PageSnap[];

  constructor(s: Session, root: string, snaps: PageSnap[]) {
    this.s = s;
    this.root = root;
    this.snaps = snaps;
  }

  get safety() {
    return this.s.cfg.safety;
  }

  /** How many discovered targets a test should try: more at the full level (the owner's own test environment). */
  targetLimit(base: number): number {
    return this.s.cfg.safety === "full" ? base * 4 : base;
  }

  /** Stops the run promptly when asked (throws StopError); call it inside loops. */
  check(): void {
    this.s.check();
  }

  /** True when there is no time left for this test. */
  out(until: number): boolean {
    return Date.now() > until;
  }

  /** Waits so probe requests never exceed 4 per second. */
  pace(): Promise<void> {
    return this.s.pace();
  }

  /** One in-scope GET/HEAD request from inside the page (no cookies unless asked). Never creates findings by itself. */
  probe(url: string, o: ProbeOptions = {}): Promise<ProbeResult> {
    return this.s.probe(url, o);
  }

  /** Runs an expression in the tested page and returns its value. */
  evaluate<T>(expr: string, timeoutMs?: number): Promise<T> {
    return this.s.evaluate<T>(expr, timeoutMs);
  }

  /** Runs a self-contained function inside the tested page (stringified). */
  call<T>(fn: (...args: any[]) => T, ...args: unknown[]): Promise<Awaited<T>> {
    return this.s.call<T>(fn, ...args);
  }

  /** Configured test accounts (for authentication / session / authorization tests). Never real users. */
  get accounts(): Account[] {
    return this.s.cfg.accounts;
  }

  /** Every in-scope URL the run has seen: pages, links, documents and GET endpoints (markers filtered out). */
  knownUrls(): string[] {
    const all = new Set<string>([...this.s.pages, ...this.s.seenUrls, ...this.s.docs.keys()]);
    for (const e of this.s.endpoints.values()) if (e.method === "GET") all.add(e.url);
    return [...all].filter((u) => {
      if (!inScope(u, this.s.cfg.scope)) return false;
      try {
        return !/data-nsp|nsp[0-9a-z]{6}/i.test(decodeURIComponent(u));
      } catch {
        return true;
      }
    });
  }

  /** URL query parameters worth probing (from GET forms and links), redirect params excluded. */
  paramTargets(limit = 24): ParamTarget[] {
    const seen = new Set<string>();
    const out: ParamTarget[] = [];
    const add = (url: string, param: string, via: string) => {
      let key: string;
      try {
        const u = new URL(url);
        key = `${u.origin}${u.pathname}|${param}`;
      } catch {
        return;
      }
      if (seen.has(key) || !inScope(url, this.s.cfg.scope) || REDIRECT_PARAM.test(param) || this.s.riskyUrl(url)) return;
      seen.add(key);
      out.push({ url, param, via });
    };
    for (const p of this.snaps) for (const f of p.forms) if (f.method === "get" && !f.hasPassword) for (const n of f.names) add(withParam(f.action, n, "test"), n, `the GET form "${f.label || "form"}" on ${shortUrl(p.url)}`);
    for (const u of this.knownUrls()) for (const n of paramNames(u).slice(0, 4)) add(u, n, "a link on the site");
    return out.slice(0, limit);
  }

  /** Parameters in single-page-app hash routes ("#/search?q=…"): only the browser sees them, so test them in the tab. */
  hashTargets(limit = 8): ParamTarget[] {
    const seen = new Set<string>();
    const out: ParamTarget[] = [];
    for (const u of this.s.hashRoutes) {
      if (!inScope(u, this.s.cfg.scope)) continue;
      for (const p of hashParamNames(u)) {
        const route = new URL(u).hash.split("?")[0];
        const key = `${new URL(u).pathname}${route}|${p}`;
        if (seen.has(key) || REDIRECT_PARAM.test(p) || this.s.riskyUrl(u)) continue;
        seen.add(key);
        out.push({ url: u, param: p, via: "a link on the site (hash route)" });
      }
    }
    return out.slice(0, limit);
  }

  /** Redirect-style parameters (next, url, return…) across known URLs — for client/server redirect tests. */
  redirectTargets(limit = 8): ParamTarget[] {
    const seen = new Set<string>();
    const out: ParamTarget[] = [];
    for (const u of this.knownUrls()) {
      for (const p of paramNames(u).filter((n) => REDIRECT_PARAM.test(n))) {
        const key = `${new URL(u).pathname}|${p}`;
        if (!seen.has(key) && !this.s.riskyUrl(u)) {
          seen.add(key);
          out.push({ url: u, param: p, via: "a link on the site" });
        }
      }
    }
    return out.slice(0, limit);
  }

  /**
   * Shows a page in the tab so the next finding's screenshot captures the exploited/affected state. In-scope GET
   * only (the scope guard blocks any off-site hop). Returns true when the tab reached an in-scope page.
   */
  async showInTab(url: string): Promise<boolean> {
    if (!inScope(url, this.s.cfg.scope) || this.s.riskyUrl(url)) return false;
    this.s.markCrafted(url);
    const ok = await this.s.navigate(url);
    await this.s.settle(1500);
    return ok && inScope(this.s.currentUrl, this.s.cfg.scope);
  }

  /** Re-snapshots the current page (DOM facts; storage values are tested in-page and never leave it). */
  async snapshot(): Promise<PageSnap | null> {
    const snap = await this.s.call(AUDIT_SNAPSHOT, STORAGE_KEY, JWT_VALUE).catch(() => null);
    return snap && inScope(snap.url, this.s.cfg.scope) ? snap : null;
  }

  /**
   * Raises a security finding. By default it captures an evidence screenshot of whatever the tab currently shows, so
   * call showInTab() first to put the proof on screen. Pass evidence:false only when there is nothing to show.
   */
  finding(f: { severity: Severity; kind: string; title: string; detail: string; url?: string; steps: string[]; evidence?: boolean }): void {
    this.s.addFinding({ mode: "security", evidence: f.evidence !== false, screenshot: f.evidence === false ? false : undefined, severity: f.severity, kind: f.kind, title: f.title, detail: f.detail, url: f.url, steps: f.steps });
  }

  /** Adds a note to the "Security (VAPT)" check (e.g. what was and wasn't tested, and why). */
  note(msg: string): void {
    this.s.noteCheck("vapt", msg);
  }

  /** A short, safe form of a URL for titles and detail. */
  short(url: string): string {
    return shortUrl(url);
  }

  /** The canonical form of a URL (origin + path, query normalised) for de-duplication. */
  canon(url: string): string {
    return canonicalUrl(url);
  }
}
