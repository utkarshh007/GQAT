// HTTP response header, cookie and TLS analysis for the audit (checks "https-headers" and "general-headers").
// Pure functions, unit tested. Input headers come from CDP Network.responseReceived (main documents).
import type { Severity } from "../shared/types.ts";

export type HeaderMap = Record<string, string>;

/** Lower-cases header names and joins repeated values (CDP gives either an object of strings or of arrays). */
export function lowerHeaders(h: Record<string, unknown> | undefined | null): HeaderMap {
  const out: HeaderMap = {};
  for (const [k, v] of Object.entries(h ?? {})) {
    const key = k.toLowerCase();
    const val = Array.isArray(v) ? v.join("\n") : String(v ?? "");
    out[key] = out[key] !== undefined ? `${out[key]}\n${val}` : val;
  }
  return out;
}

/** One header problem on one page. `problem` is the same text for the same problem on every page, so it groups. */
export type HeaderIssue = { kind: string; severity: Severity; header: string; seen: string; problem: string };

export const SIX_MONTHS = 15552000;

/** max-age of a Strict-Transport-Security value, or null when absent/unparseable. */
export function hstsMaxAge(value: string): number | null {
  const m = /max-age\s*=\s*"?(\d+)"?/i.exec(value);
  return m ? Number(m[1]) : null;
}

/** Content-Security-Policy directives, by lower-case name (first occurrence wins, as browsers do). */
export function parseCsp(value: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  // Several policies (comma or newline separated) all apply; read them all.
  for (const policy of value.split(/[,\n]/)) {
    for (const part of policy.split(";")) {
      const tokens = part.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) continue;
      const name = tokens[0]!.toLowerCase();
      if (!out.has(name)) out.set(name, tokens.slice(1));
    }
  }
  return out;
}

/** Why a CSP does not really restrict scripts, or null when script sources are restricted. */
export function weakScriptPolicy(csp: string): string | null {
  const d = parseCsp(csp);
  const which = d.has("script-src") ? "script-src" : d.has("default-src") ? "default-src" : null;
  if (!which) return "the policy has no script-src or default-src directive, so scripts from anywhere are allowed";
  const src = d.get(which)!.map((s) => s.toLowerCase());
  const hasNonceOrHash = src.some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s)) || src.includes("'strict-dynamic'");
  const weak: string[] = [];
  if (src.includes("'unsafe-inline'") && !hasNonceOrHash) weak.push("'unsafe-inline'");
  if (src.includes("*")) weak.push("*");
  if (src.includes("http:") || src.includes("https:") || src.includes("data:")) weak.push(src.filter((s) => s === "http:" || s === "https:" || s === "data:").join(" "));
  if (src.includes("'unsafe-eval'")) weak.push("'unsafe-eval'");
  return weak.length ? `${which} allows ${weak.join(", ")}` : null;
}

const shorten = (v: string, n = 160) => (v.length > n ? v.slice(0, n - 1) + "…" : v);

/** Security header problems of one HTML document. HSTS is only judged on HTTPS. */
export function analyzeSecurityHeaders(h: HeaderMap, ctx: { https: boolean }): HeaderIssue[] {
  const out: HeaderIssue[] = [];
  const hsts = h["strict-transport-security"];
  if (ctx.https) {
    if (hsts === undefined) out.push({ kind: "missing-hsts", severity: "major", header: "Strict-Transport-Security", seen: "(absent)", problem: "no Strict-Transport-Security header" });
    else {
      const age = hstsMaxAge(hsts);
      if (age === null) out.push({ kind: "weak-hsts", severity: "minor", header: "Strict-Transport-Security", seen: shorten(hsts), problem: "Strict-Transport-Security has no valid max-age" });
      else if (age < SIX_MONTHS) out.push({ kind: "weak-hsts", severity: "minor", header: "Strict-Transport-Security", seen: shorten(hsts), problem: `Strict-Transport-Security max-age is ${age} s (${Math.round(age / 86400)} days), less than 6 months` });
    }
  }
  const csp = h["content-security-policy"];
  if (csp === undefined) {
    const ro = h["content-security-policy-report-only"];
    out.push({ kind: "missing-csp", severity: "major", header: "Content-Security-Policy", seen: ro ? `(only Content-Security-Policy-Report-Only: ${shorten(ro, 80)})` : "(absent)", problem: ro ? "only a report-only Content-Security-Policy (nothing is enforced)" : "no Content-Security-Policy header" });
  } else {
    const weak = weakScriptPolicy(csp);
    if (weak) out.push({ kind: "weak-csp", severity: "minor", header: "Content-Security-Policy", seen: shorten(csp), problem: `Content-Security-Policy is weak: ${weak}` });
  }
  const xfo = (h["x-frame-options"] ?? "").trim().toUpperCase();
  const frameAncestors = csp ? parseCsp(csp).get("frame-ancestors") : undefined;
  if (!/^(DENY|SAMEORIGIN)$/.test(xfo) && !frameAncestors) {
    out.push({ kind: "missing-frame-protection", severity: "major", header: "X-Frame-Options", seen: xfo ? `X-Frame-Options: ${xfo} (not DENY or SAMEORIGIN)` : "(absent, no CSP frame-ancestors either)", problem: "no X-Frame-Options and no CSP frame-ancestors" });
  }
  if ((h["x-content-type-options"] ?? "").trim().toLowerCase() !== "nosniff") {
    out.push({ kind: "missing-nosniff", severity: "minor", header: "X-Content-Type-Options", seen: h["x-content-type-options"] ? shorten(h["x-content-type-options"]) : "(absent)", problem: "no X-Content-Type-Options: nosniff" });
  }
  const rp = h["referrer-policy"];
  if (rp === undefined) out.push({ kind: "missing-referrer-policy", severity: "minor", header: "Referrer-Policy", seen: "(absent)", problem: "no Referrer-Policy header" });
  else if (/unsafe-url/i.test(rp)) out.push({ kind: "missing-referrer-policy", severity: "minor", header: "Referrer-Policy", seen: shorten(rp), problem: "Referrer-Policy is unsafe-url (full URLs leak to other sites)" });
  if (h["permissions-policy"] === undefined && h["feature-policy"] === undefined) {
    out.push({ kind: "missing-permissions-policy", severity: "info", header: "Permissions-Policy", seen: "(absent)", problem: "no Permissions-Policy header" });
  }
  if (h["cross-origin-opener-policy"] === undefined) out.push({ kind: "missing-coop", severity: "info", header: "Cross-Origin-Opener-Policy", seen: "(absent)", problem: "no Cross-Origin-Opener-Policy header" });
  return out;
}

/** Disclosure and content headers of one document. `hasMetaCharset`: the HTML declares its charset itself. */
export function analyzeGeneralHeaders(h: HeaderMap, ctx: { html: boolean; hasMetaCharset: boolean }): HeaderIssue[] {
  const out: HeaderIssue[] = [];
  const server = h["server"];
  if (server && /\d+\.\d+|\/\s*v?\d/.test(server)) out.push({ kind: "server-version-disclosure", severity: "minor", header: "Server", seen: shorten(server), problem: `the Server header reveals the software version ("${shorten(server, 60)}")` });
  for (const name of ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]) {
    const v = h[name];
    if (v) {
      const pretty = name.replace(/(^|-)([a-z])/g, (_m, d: string, c: string) => d + c.toUpperCase()).replace("Aspnet", "AspNet").replace("Aspnetmvc", "AspNetMvc");
      out.push({ kind: "powered-by-disclosure", severity: "minor", header: pretty, seen: shorten(v), problem: `the ${pretty} header reveals the technology ("${shorten(v, 60)}")` });
    }
  }
  const ct = h["content-type"];
  if (!ct) out.push({ kind: "missing-content-type", severity: "minor", header: "Content-Type", seen: "(absent)", problem: "no Content-Type header" });
  else if (ctx.html && !/charset=/i.test(ct) && !ctx.hasMetaCharset) out.push({ kind: "missing-charset", severity: "info", header: "Content-Type", seen: shorten(ct), problem: "no character set declared (neither in Content-Type nor in a <meta charset>)" });
  return out;
}

/** True when a Cache-Control value prevents storing the response. */
export function preventsCaching(h: HeaderMap): boolean {
  return /no-store/i.test(h["cache-control"] ?? "");
}

/** True for text responses (HTML, CSS, JS, JSON, SVG, XML) that are worth compressing. */
export function compressible(mime: string): boolean {
  return /^(text\/|application\/(javascript|x-javascript|json|xml|ld\+json|manifest\+json)|image\/svg\+xml)/i.test(mime);
}

// ---------- cookies ----------

export type CookieFacts = { name: string; domain: string; path: string; secure: boolean; httpOnly: boolean; sameSite?: string; session?: boolean; expires?: number };

const SESSION_NAME = /(^|[_.-])(sess(ion)?|sid|ssid|auth|token|jwt|login|logged[_-]?in|remember(_?me)?|identity|access|refresh)([_.-]|$)|^(connect\.sid|phpsessid|jsessionid|asp\.net_sessionid|aspxauth|\.aspxauth|laravel_session|_session_id|sessionid|session_id|csrftoken)$/i;
const TRACKING_NAME = /^(_ga(_.+)?|_gid|_gat(_.+)?|_gcl_(au|aw|dc)|_fbp|_fbc|_hj.*|__utm[a-z]|_uet(sid|vid)|_clck|_clsk|_pin_unauth|_tt_enable_cookie|_ttp|ajs_(anonymous|user)_id|mp_.*_mixpanel|_mkto_trk|hubspotutk|__hs(tc|sc)|_ym_.*|IDE|test_cookie|NID|personalization_id|_scid|_rdt_uuid|_li_ss|li_sugr|bcookie|lidc)$/i;

/** A cookie whose name suggests it carries a session or credential. */
export function isSessionLikeCookie(name: string): boolean {
  return SESSION_NAME.test(name) && !TRACKING_NAME.test(name);
}

/** A cookie set by an analytics or advertising tracker. */
export function isTrackingCookie(name: string): boolean {
  return TRACKING_NAME.test(name);
}

/** Problems with one cookie's flags; null when fine. Session-like cookies readable by scripts are major. */
export function cookieProblems(c: CookieFacts, https: boolean): { severity: Severity; problems: string[] } | null {
  const problems: string[] = [];
  let severity: Severity = "minor";
  const sessionLike = isSessionLikeCookie(c.name);
  if (sessionLike && !c.httpOnly) {
    problems.push("no HttpOnly flag, so page scripts (and any injected script) can read it");
    severity = "major";
  }
  if (https && !c.secure) {
    problems.push("no Secure flag, so it can be sent over plain HTTP");
    if (sessionLike) severity = "major";
  }
  const ss = (c.sameSite ?? "").toLowerCase();
  if (ss === "none" && !c.secure) problems.push("SameSite=None without Secure (browsers reject or ignore it)");
  else if (sessionLike && !ss) problems.push("no SameSite attribute");
  if (!problems.length) return null;
  return { severity, problems };
}

// ---------- TLS ----------

/** Weak protocol or a certificate close to expiry. `validTo` and `now` are in seconds since the epoch. */
export function tlsProblems(sd: { protocol?: string; validTo?: number }, nowSec: number): { kind: "weak-tls" | "certificate-expiring"; severity: Severity; detail: string }[] {
  const out: { kind: "weak-tls" | "certificate-expiring"; severity: Severity; detail: string }[] = [];
  const proto = sd.protocol ?? "";
  const m = /TLS\s*1\.(\d)/i.exec(proto);
  if (/SSL/i.test(proto) || (m && Number(m[1]) < 2)) out.push({ kind: "weak-tls", severity: "major", detail: `the connection was negotiated with ${proto}, older than TLS 1.2` });
  if (sd.validTo) {
    const days = Math.floor((sd.validTo - nowSec) / 86400);
    const date = new Date(sd.validTo * 1000).toISOString().slice(0, 10);
    if (days < 0) out.push({ kind: "certificate-expiring", severity: "critical", detail: `the TLS certificate expired on ${date}` });
    else if (days <= 30) out.push({ kind: "certificate-expiring", severity: days <= 7 ? "major" : "minor", detail: `the TLS certificate expires on ${date} (in ${days} day${days === 1 ? "" : "s"})` });
  }
  return out;
}

// ---------- grouping ----------

/** Groups the same header problem across pages: one entry per kind + problem, listing the pages and values seen. */
export function groupIssues(pages: { url: string; issues: HeaderIssue[] }[]): { issue: HeaderIssue; pages: string[]; seen: string[] }[] {
  const by = new Map<string, { issue: HeaderIssue; pages: string[]; seen: string[] }>();
  for (const p of pages) {
    for (const i of p.issues) {
      const key = `${i.kind}|${i.problem}`;
      const g = by.get(key) ?? { issue: i, pages: [], seen: [] };
      if (!g.pages.includes(p.url)) g.pages.push(p.url);
      if (!g.seen.includes(i.seen)) g.seen.push(i.seen);
      by.set(key, g);
    }
  }
  return [...by.values()];
}

/** True for hosts where plain HTTP is expected (local development). */
export function isLocalHost(host: string): boolean {
  return /^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|::1)$/i.test(host) || /\.localhost$/i.test(host);
}

/** True for a host only reachable inside a network (private addresses, intranet names): not a public website, so
 * search engines, sitemaps and public policy pages do not apply to it the same way. */
export function isPrivateHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (isLocalHost(host) || /\.(local|internal|intranet|corp|lan|home|test)$/.test(h) || !h.includes(".")) return true;
  const m = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(h);
  if (m) {
    const a = Number(m[1]), b = Number(m[2]);
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  return /^f[cd][0-9a-f]{2}:/.test(h) || /^fe80:/.test(h);
}
