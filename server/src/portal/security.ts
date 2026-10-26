// Credentials and authorized origins for the portal. Passwords use scrypt (node:crypto); session, invitation and
// installation tokens are random and stored only as SHA-256 hashes. Pure functions, unit tested.
import { createHash, randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto";

const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const key = scryptSync(password, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString("base64url")}$${key.toString("base64url")}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const [N, r, p] = parts.slice(1, 4).map(Number) as [number, number, number];
  const salt = Buffer.from(parts[4]!, "base64url");
  const expected = Buffer.from(parts[5]!, "base64url");
  const key = scryptSync(password, salt, expected.length, { N, r, p, maxmem: 64 * 1024 * 1024 });
  return key.length === expected.length && timingSafeEqual(key, expected);
}

/** A password policy that is easy to explain: 12+ characters, not all one class of character. */
export function passwordProblem(password: string): string | null {
  if (password.length < 12) return "Password must be at least 12 characters.";
  if (password.length > 200) return "Password must be at most 200 characters.";
  if (/^[a-z]+$/i.test(password) || /^\d+$/.test(password)) return "Use a mix of letters and numbers or symbols.";
  return null;
}

/** A random token: the plaintext is shown once (or set as a cookie); only its hash is stored. */
export function newToken(prefix: string): { token: string; hash: string } {
  const token = `${prefix}${randomBytes(32).toString("base64url")}`;
  return { token, hash: sha256(token) };
}

export function sha256(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

export function newId(prefix: string): string {
  return `${prefix}_${randomUUID().replaceAll("-", "").slice(0, 20)}`;
}

// ---------- authorized origins ----------

/**
 * Normalizes an origin for a project scope: http(s) only, lower-case host, default ports dropped, no path, query,
 * fragment, credentials or wildcards (subdomains are a separate, explicit flag). Returns null when invalid.
 */
export function normalizeOrigin(raw: string): string | null {
  const s = raw.trim();
  if (!s || /[*\s]/.test(s)) return null;
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  if (u.username || u.password || u.search || u.hash || (u.pathname !== "/" && u.pathname !== "")) return null;
  if (!u.hostname || u.hostname.endsWith(".")) return null;
  return u.origin.toLowerCase();
}

export type ScopeRule = { origin: string; includeSubdomains: boolean };

/**
 * Loopback, private, link-local (including cloud metadata 169.254.169.254), unspecified and internal-only hosts.
 * Self-serve scans of these are refused unless the server allows private targets (local development).
 */
export function isRestrictedHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h === "metadata.google.internal") return true;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  if (h.includes(":")) return h === "::" || h === "::1" || /^f[cd]/.test(h) || /^fe[89ab]/.test(h) || h.startsWith("::ffff:");
  return false;
}

/** True when the URL's origin is an authorized origin, or a subdomain of one whose rule explicitly allows that. */
export function originAuthorized(url: string, rules: ScopeRule[]): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  for (const r of rules) {
    const a = new URL(r.origin);
    if (a.protocol !== u.protocol || a.port !== u.port) continue;
    const host = u.hostname.toLowerCase();
    if (host === a.hostname) return true;
    if (r.includeSubdomains && host.endsWith("." + a.hostname)) return true;
  }
  return false;
}
