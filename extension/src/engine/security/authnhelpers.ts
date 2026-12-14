// Pure, unit-tested helpers for the authentication WSTG tests (OWASP WSTG 04). They judge the SHAPE of a response or a
// cookie/token without ever storing or echoing a secret value: which default credential pairs to try, whether two
// login/reset responses distinguish a valid username from an invalid one, which security questions are weak, whether a
// persistent "remember me" cookie is insecure, whether a sensitive page is cacheable, and whether a reset token is
// weak. No real password is ever guessed here; the bounded default set is well-known demo pairs only. See
// ARCHITECTURE.md "v1.2: WSTG deep-security tests".

/** A SMALL fixed set of well-known default/demo credential pairs. This is a bounded presence check, never brute force. */
export const DEFAULT_CREDENTIALS: { user: string; pass: string }[] = [
  { user: "admin", pass: "admin" },
  { user: "test", pass: "test" },
  { user: "demo", pass: "demo" },
];

/**
 * A SMALL fixed set of generic SQL-injection login-bypass payloads (OWASP WSTG 04-04 / 07-05). Each makes a login query
 * built as "username = '…' AND password = '…'" always true, or comments out the password check, in the quoting styles
 * of the common databases. `pass: null` means a random wrong password is typed, so only the injection can sign in.
 */
export const SQLI_LOGIN_PAYLOADS: { user: string; pass: string | null }[] = [
  // Each attempt is a real sign-in through the form, so this list is kept short: these six cover the comment styles
  // (--, #) and the quote styles (', ", ')) that the common databases use, which is where nearly all real hits come
  // from. A longer list costs the rest of the security suite more time than the extra coverage is worth.
  { user: "admin' --", pass: null },
  { user: "admin' #", pass: null },
  { user: "admin", pass: "' or 1=1--" },
  { user: "' or '1'='1' --", pass: null },
  { user: "admin') --", pass: null },
  { user: 'admin" --', pass: null },
];

const NOUSER = /(no account|not found|no such user|unknown user|does not exist|isn'?t registered|user unknown)/i;
const WRONGPW = /(wrong password|incorrect password|invalid password|bad password)/i;

/** Whether a login/reset response to a likely-valid username differs from a clearly-invalid one in a way that reveals
 * account existence (different status, or a "no such user" vs "wrong password" message). Benign and bounded. */
export function enumerationDiffers(valid: { status: number; body: string }, invalid: { status: number; body: string }): { differs: boolean; reason: string } {
  if (valid.status && invalid.status && valid.status !== invalid.status) {
    return { differs: true, reason: `the response status differs (HTTP ${valid.status} for a likely-valid username vs HTTP ${invalid.status} for an invalid one)` };
  }
  const vNo = NOUSER.test(valid.body || "");
  const iNo = NOUSER.test(invalid.body || "");
  const vPw = WRONGPW.test(valid.body || "");
  const iPw = WRONGPW.test(invalid.body || "");
  if (vNo !== iNo || vPw !== iPw) {
    return { differs: true, reason: 'the message reveals whether the account exists (a "no such user" response differs from a "wrong password" response)' };
  }
  return { differs: false, reason: "" };
}

const WEAK_QUESTIONS = [
  /favou?rite colou?r/i,
  /(pet'?s? name|name of your (first )?pet)/i,
  /mother'?s maiden name/i,
  /(first school|school you attended|name of your school)/i,
  /(favou?rite (food|movie|film|sport|team|book))/i,
  /(city|town) (where )?you were born/i,
  /nickname/i,
];

/** Weak, guessable security questions found in the text of a reset/registration page (matched phrases only). */
export function weakSecurityQuestions(text: string): string[] {
  const out: string[] = [];
  for (const re of WEAK_QUESTIONS) {
    const m = re.exec(text || "");
    if (m && !out.includes(m[0].toLowerCase())) out.push(m[0].toLowerCase());
  }
  return out;
}

function tryBase64(s: string): string | null {
  try {
    const norm = s.replace(/-/g, "+").replace(/_/g, "/");
    if (typeof atob === "function") return atob(norm);
    const B = (globalThis as { Buffer?: { from(s: string, enc: string): { toString(enc: string): string } } }).Buffer;
    return B ? B.from(norm, "base64").toString("latin1") : null;
  } catch {
    return null;
  }
}

/** A predictable/reversible token shape (short, numeric, or just encoded account data). Reason, else null; never the value. */
export function predictableTokenShape(value: string): string | null {
  const s = (value || "").trim();
  if (!s) return null;
  if (s.length < 16) return "its value is short enough to guess or brute-force";
  if (/^\d+$/.test(s)) return "its value is purely numeric, so it can be enumerated";
  if (/^[A-Za-z0-9+/_=-]{8,}$/.test(s)) {
    const d = tryBase64(s);
    if (d && /^[\x20-\x7e]+$/.test(d) && /[:@|]/.test(d)) return "its value is just reversible-encoded account data, not a random token";
  }
  return null;
}

export type CookieFacts = { name: string; value?: string; httpOnly?: boolean; expires?: number; session?: boolean };

/** An insecure persistent "remember me" auth cookie: long-lived AND script-readable (no HttpOnly) or predictable in
 * shape. Returns a reason (never the value), else null. */
export function insecurePersistentCookie(c: CookieFacts, now = Date.now() / 1000): string | null {
  const longLived = !c.session && (c.expires ?? 0) > now + 30 * 86400; // persists for more than 30 days
  if (!longLived) return null;
  const reasons: string[] = [];
  if (c.httpOnly === false) reasons.push("it is readable by page scripts (no HttpOnly), so any script or XSS can steal it");
  const shape = predictableTokenShape(c.value ?? "");
  if (shape) reasons.push(shape);
  if (!reasons.length) return null;
  const days = Math.round(((c.expires ?? now) - now) / 86400);
  return `the persistent "${c.name}" cookie lasts about ${days} days and ${reasons.join(" · ")}`;
}

/** True when a response's Cache-Control does NOT stop the browser caching a sensitive page (so it lingers in the cache
 * and the back button). */
export function cacheAllowsSensitive(cacheControl: string | undefined): boolean {
  const cc = (cacheControl || "").toLowerCase();
  if (!cc) return true;
  return !/(no-store|no-cache|private|max-age=0)/.test(cc);
}

/** A password-reset token whose shape is weak (short, numeric or low-variety). Reason, else null; never the value. */
export function weakResetToken(token: string): string | null {
  const t = (token || "").trim();
  if (!t) return null;
  if (t.length < 10) return `the reset token is only ${t.length} characters long (short enough to guess or brute-force)`;
  if (/^\d+$/.test(t)) return "the reset token is purely numeric, so it can be guessed or enumerated";
  if (new Set(t).size <= 4) return `the reset token uses only ${new Set(t).size} distinct characters (very low entropy)`;
  return null;
}
