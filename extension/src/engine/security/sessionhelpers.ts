// Pure, unit-tested helpers for the session-management WSTG tests (OWASP WSTG 06). They recognise session/auth cookie
// names, estimate the entropy/shape of a session identifier (to judge whether it is weak) WITHOUT storing the value,
// spot session ids exposed in page URLs, and flag excessively long-lived session cookies. Judging a value's shape is
// safe: we read our own browser cookie, measure it, and report only the shape. See ARCHITECTURE.md "v1.2".

const SESSION_COOKIE = /^(sid|ssid|sess|session|sessionid|session[_-]?id|jsessionid|phpsessid|asp\.?net[_-]?sessionid|connect\.sid|auth|authid|auth[_-]?token|token|csrftoken|xsrf[_-]?token|remember[_-]?me)$/i;
/** True when a cookie name looks like a session / authentication identifier. */
export function isSessionCookieName(name: string): boolean {
  return SESSION_COOKIE.test((name ?? "").trim());
}

/** Session-id-style query parameters that must never travel in a URL. */
const SESSION_PARAM = /^(sid|ssid|sessionid|session[_-]?id|jsessionid|phpsessid|aspsessionid|asp\.?net[_-]?sessionid|session|auth|authtoken|token|access[_-]?token)$/i;

/** Rough Shannon entropy in bits for the whole string (per-character entropy x length). */
export function shannonEntropyBits(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let perChar = 0;
  for (const c of counts.values()) {
    const p = c / value.length;
    perChar -= p * Math.log2(p);
  }
  return perChar * value.length;
}

/** Judge the SHAPE of a session id: weak when short, all-numeric, sequential-looking, or low total entropy. The reason
 * never contains the value itself, only a description of its shape. */
export function looksWeakSessionId(value: string): { weak: boolean; reason: string } {
  const v = (value ?? "").trim();
  if (!v) return { weak: false, reason: "" };
  if (v.length < 16) return { weak: true, reason: `it is only ${v.length} characters long (too short to resist guessing)` };
  if (/^\d+$/.test(v)) return { weak: true, reason: "it is purely numeric, so it can be enumerated or incremented" };
  if (/^(0x)?[0-9a-f]+$/i.test(v) && /^(\d{4,})$/.test(v.replace(/\D/g, "")) && v.length <= 12) return { weak: true, reason: "it looks like a counter or timestamp" };
  const bits = shannonEntropyBits(v);
  const distinct = new Set(v).size;
  if (bits < 48 || distinct <= 4) return { weak: true, reason: `it carries only about ${Math.round(bits)} bits of entropy (roughly ${distinct} distinct characters), far below a secure random identifier` };
  return { weak: false, reason: "" };
}

/** Session-id-style parameters found inside URLs in a page body (href/src attributes or raw links). Returns the
 * parameter NAMES only (never the value), with the path they appear on, so a session id leaking through the address
 * bar / history / Referer can be reported without copying the id. */
export function sessionIdsInUrls(body: string): { param: string; where: string }[] {
  const out: { param: string; where: string }[] = [];
  const seen = new Set<string>();
  const urlRe = /\b(?:href|src|action)\s*=\s*['"]([^'"]+)['"]|(https?:\/\/[^\s"'<>]+)|((?:\/[^\s"'<>?#]*)\?[^\s"'<>]+)/gi;
  for (const m of body.matchAll(urlRe)) {
    const raw = m[1] ?? m[2] ?? m[3];
    if (!raw) continue;
    // Match ?name=... or ;jsessionid=... segments.
    for (const pm of raw.matchAll(/[?&;]([A-Za-z0-9_.-]+)=/g)) {
      const name = pm[1]!;
      if (!SESSION_PARAM.test(name) || seen.has(name)) continue;
      seen.add(name);
      const where = raw.split(/[?;]/)[0] || raw;
      out.push({ param: name, where: where.slice(0, 120) });
    }
  }
  return out;
}

export type CookieFacts = { name: string; expires?: number; session?: boolean };
const DAY = 86400;
/** A session/auth cookie that lives far too long (an explicit Expires/Max-Age more than 7 days out). Returns a reason,
 * else null. A browser cannot see a server-side idle timeout, so this only flags the over-long persistent case. */
export function longLivedSessionCookie(c: CookieFacts, maxDays = 7): string | null {
  if (!isSessionCookieName(c.name)) return null;
  if (c.session) return null; // a pure session cookie (cleared on browser close) is not the over-long case
  const exp = c.expires ?? -1;
  if (exp <= 0) return null;
  const days = (exp - Date.now() / 1000) / DAY;
  if (days > maxDays) return `the session cookie "${c.name}" persists for about ${Math.round(days)} days (longer than the ${maxDays}-day guideline), so a stolen cookie stays valid for a long time`;
  return null;
}
