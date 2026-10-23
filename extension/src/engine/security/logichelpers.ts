// Pure, unit-tested helpers for the business-logic WSTG tests (OWASP WSTG 10). They judge timing differentials,
// the absence of rate limiting, acceptance of logically-invalid data, missing integrity on client-controlled values,
// and missing Subresource Integrity on third-party scripts. All thresholds are conservative. See ARCHITECTURE.md
// "v1.2: WSTG deep-security tests".

function avg(a: number[]): number {
  return a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0;
}

/** A timing leak: a request for a valid account is reliably slower than one for an invalid account (every valid
 * sample above every invalid one, and the averages differ by at least `minGap` ms). Heuristic and conservative. */
export function timingLeaks(validMs: number[], invalidMs: number[], minGap = 120): { leaks: boolean; reason: string } {
  if (validMs.length < 2 || invalidMs.length < 2) return { leaks: false, reason: "" };
  const vMin = Math.min(...validMs);
  const iMax = Math.max(...invalidMs);
  const vAvg = avg(validMs);
  const iAvg = avg(invalidMs);
  if (vMin > iMax && vAvg - iAvg >= minGap) {
    return { leaks: true, reason: `a request for a valid account was consistently slower (about ${Math.round(vAvg)} ms vs ${Math.round(iAvg)} ms for an unknown one), which leaks whether an account exists` };
  }
  return { leaks: false, reason: "" };
}

/** No rate limiting observed across a small burst: nothing was throttled/blocked (no 429/503/403). */
export function noRateLimit(statuses: number[]): boolean {
  if (statuses.length < 3) return false;
  return !statuses.some((s) => s === 429 || s === 503 || s === 403);
}

/** The app accepted logically-invalid but well-formed data (a 2xx carrying the acceptance marker). */
export function acceptedInvalid(status: number, body: string, marker = "NSP-ACCEPTED"): boolean {
  return status >= 200 && status < 300 && (body || "").includes(marker);
}

const SECURITY_FIELD = /(price|total|amount|discount|role|is[_-]?admin|cost|balance|credit)/i;
const INTEGRITY_FIELD = /name=["'](sig|signature|hmac|mac|_token|integrity|csrf|checksum)["']/i;

/** A hidden, client-controlled security value (price/total/role/discount/…) present in HTML with no integrity token
 * alongside it. Returns the field name, else null. */
export function unsignedClientValue(html: string): { field: string } | null {
  const h = html || "";
  const re = /<input\b[^>]*>/gi;
  for (const m of h.matchAll(re)) {
    const tag = m[0];
    if (!/type=["']hidden["']/i.test(tag)) continue;
    const name = /name=["']([^"']+)["']/i.exec(tag)?.[1] ?? "";
    if (SECURITY_FIELD.test(name) && !INTEGRITY_FIELD.test(h)) return { field: name };
  }
  return null;
}

/** Third-party <script src> tags (a different origin) with no Subresource Integrity attribute. Returns the hosts. */
export function scriptsMissingSri(html: string, pageOrigin: string): string[] {
  const out: string[] = [];
  for (const m of (html || "").matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi)) {
    const tag = m[0];
    const src = m[1]!;
    let host = "";
    try {
      const u = new URL(src, pageOrigin);
      if (u.origin === pageOrigin) continue; // same-origin scripts do not need SRI
      host = u.host;
    } catch {
      continue;
    }
    if (!/\bintegrity\s*=/i.test(tag)) out.push(host);
  }
  return [...new Set(out)];
}
