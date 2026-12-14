// Scope rules: which URLs the spider may visit or replay. Pure functions, unit tested.

export type ScopeEntry = { protocol: string; host: string; wildcard: boolean; port: string; path: string };

/** Parses "https://app.example.com", "app.example.com", "http://localhost:3000/app" or "https://*.example.com". */
export function parseScopeEntry(raw: string): ScopeEntry | null {
  let s = raw.trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = (/^(localhost|127\.|\[::1\])/i.test(s) ? "http://" : "https://") + s;
  const wildcard = /^[a-z]+:\/\/\*\./i.test(s);
  if (wildcard) s = s.replace("*.", "");
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  let path = u.pathname || "/";
  if (!path.endsWith("/")) path = /\/[^/]*\.[a-z0-9]+$/i.test(path) ? path.replace(/\/[^/]*$/, "/") : path + "/";
  return { protocol: u.protocol, host: u.hostname.toLowerCase(), wildcard, port: u.port, path };
}

export function normalizeScope(raw: string[]): string[] {
  const out: string[] = [];
  for (const r of raw) {
    const e = parseScopeEntry(r);
    if (!e) continue;
    const s = `${e.protocol}//${e.wildcard ? "*." : ""}${e.host}${e.port ? ":" + e.port : ""}${e.path === "/" ? "" : e.path.replace(/\/$/, "")}`;
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

/** True when the URL is http(s) and matches one of the scope entries (origin, optional *. subdomains, path prefix). */
export function inScope(url: string, scope: string[]): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  const host = u.hostname.toLowerCase();
  for (const raw of scope) {
    const e = parseScopeEntry(raw);
    if (!e) continue;
    if (e.port !== u.port) continue;
    // An http:// entry also covers the same site upgraded to https:// (default ports); never the reverse.
    if (e.protocol !== u.protocol && !(e.protocol === "http:" && u.protocol === "https:" && !e.port)) continue;
    const hostOk = e.wildcard ? host === e.host || host.endsWith("." + e.host) : host === e.host;
    if (!hostOk) continue;
    if (e.path !== "/" && !(u.pathname + "/").startsWith(e.path)) continue;
    return true;
  }
  return false;
}

/** The first URL the run starts from: the scope root of the first entry. */
export function scopeRoot(scope: string[]): string | null {
  const e = parseScopeEntry(scope[0] ?? "");
  if (!e) return null;
  return `${e.protocol}//${e.host}${e.port ? ":" + e.port : ""}${e.path}`;
}

/** Origins to request host permission for (chrome.permissions "origins" patterns). */
export function permissionPatterns(scope: string[]): string[] {
  const out = new Set<string>();
  for (const raw of scope) {
    const e = parseScopeEntry(raw);
    if (!e) continue;
    // Match patterns ignore ports, so "http://localhost/*" covers "http://localhost:4517".
    out.add(`${e.protocol}//${e.wildcard ? "*." : ""}${e.host}/*`);
  }
  return [...out];
}

const NON_PROD = /(^|[.-])(test|testing|staging|stage|stg|dev|develop|qa|uat|sandbox|preview|demo|local)([.-]|\d|$)|^localhost$|^127\.|^10\.|^192\.168\.|^\[::1\]$|\.local$|\.test$|\.localhost$/i;

/** True when no scope entry looks like a test environment (no "test", "staging", "dev", "qa", "uat", "localhost"…). */
export function isProductionLike(scope: string[]): boolean {
  const entries = scope.map(parseScopeEntry).filter((e): e is ScopeEntry => !!e);
  if (!entries.length) return false;
  return entries.some((e) => !NON_PROD.test(e.host));
}

/** A URL with the fragment removed; used as the identity of a page. */
/**
 * Query parameters that identify a campaign or a click, never the page. Stripping them keeps one page from being
 * crawled and counted once per advertisement that links to it.
 */
const TRACKING_PARAM =
  /^(utm_[a-z_]+|gclid|gclsrc|gbraid|wbraid|dclid|fbclid|msclkid|yclid|twclid|ttclid|li_fat_id|igshid|mc_cid|mc_eid|_hsenc|_hsmi|hsctatracking|vero_id|oly_enc_id|oly_anon_id|pk_campaign|pk_kwd|piwik_campaign|matomo_campaign|s_kwcid|epik|_branch_match_id|_gl)$/i;

/**
 * The identity of a page, so the same page is visited and counted once however it was linked. Normalizes the parts
 * of a URL that never change which page is served: the fragment, tracking parameters, the order of the remaining
 * parameters, an empty query, and a trailing slash.
 *
 * It is deliberately conservative about everything else. The scheme, the host and the case of the path are left
 * alone: `http://` and `https://`, `www` and bare, `/About` and `/about` can all be genuinely different responses,
 * and the audit checks some of those differences on purpose.
 *
 * This is an identity key, not an address to open — see Session.enqueue, which keeps the original URL to navigate
 * to. Some servers answer `/about/` and 404 on `/about`, so opening the normalized form would invent dead links.
 */
export function canonicalUrl(url: string): string {
  try {
    const u = new URL(url);
    u.hash = "";
    for (const name of [...u.searchParams.keys()]) if (TRACKING_PARAM.test(name)) u.searchParams.delete(name);
    u.searchParams.sort();
    if (u.pathname.length > 1 && u.pathname.endsWith("/")) u.pathname = u.pathname.replace(/\/+$/, "") || "/";
    const s = u.toString();
    return s.endsWith("?") ? s.slice(0, -1) : s;
  } catch {
    return url;
  }
}

/** "/orders/123?x=1" → "/orders/:n" so similar pages and endpoints group together. */
export function urlPattern(url: string): string {
  try {
    const u = new URL(url);
    return u.pathname.replace(/\/\d+(?=\/|$)/g, "/:n").replace(/\/[0-9a-f]{8}-[0-9a-f-]{27,}(?=\/|$)/gi, "/:id");
  } catch {
    return url;
  }
}

export function sameOrigin(a: string, b: string): boolean {
  try {
    return new URL(a).origin === new URL(b).origin;
  } catch {
    return false;
  }
}
