// Security probe definitions and verdicts for the security (VAPT) mode: the fixed list of sensitive paths and their
// content signatures, directory-listing and SQL-error recognition, harmless markers, parameter selection, CORS and
// storage verdicts, and a rate limiter. Pure, unit tested. See ARCHITECTURE.md "Safety rules for the new checks".
import type { Severity } from "../shared/types.ts";

/** At most 12 well-known sensitive paths. `signature` must match the start of the body for the file to count. */
export const SENSITIVE_FILES: { path: string; what: string; signature: string; severity: Severity }[] = [
  { path: "/.git/config", what: "Git repository configuration (the source code history may be downloadable)", signature: "^\\s*\\[(core|remote|branch)", severity: "critical" },
  { path: "/.git/HEAD", what: "Git repository HEAD file", signature: "^ref: refs/", severity: "critical" },
  { path: "/.env", what: "environment file (usually holds passwords and API keys)", signature: "^\\s*(#.*\\n\\s*)*[A-Z][A-Z0-9_]*\\s*=", severity: "critical" },
  { path: "/.env.production", what: "production environment file", signature: "^\\s*(#.*\\n\\s*)*[A-Z][A-Z0-9_]*\\s*=", severity: "critical" },
  { path: "/.svn/entries", what: "Subversion metadata", signature: "^(\\d+\\s*$|<\\?xml[^>]*>\\s*<wc-entries)", severity: "major" },
  { path: "/.DS_Store", what: "macOS folder index (lists file names)", signature: "^\\0\\0\\0\\x01Bud1", severity: "minor" },
  { path: "/.htpasswd", what: "Apache password file", signature: "^[\\w.-]+:(\\$apr1\\$|\\$2[aby]\\$|\\{SHA\\}|[./\\w]{13}$)", severity: "critical" },
  { path: "/backup.zip", what: "backup archive", signature: "^PK\\x03\\x04", severity: "critical" },
  { path: "/backup.sql", what: "database dump", signature: "(CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)", severity: "critical" },
  { path: "/db.sql", what: "database dump", signature: "(CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)", severity: "critical" },
  { path: "/wp-config.php.bak", what: "WordPress configuration backup", signature: "<\\?php[\\s\\S]{0,2000}DB_(NAME|PASSWORD)", severity: "critical" },
  { path: "/config.php.bak", what: "PHP configuration backup", signature: "<\\?php", severity: "critical" },
];

/** Common folders checked for a directory listing. */
export const LISTING_DIRS = ["/uploads/", "/static/", "/backup/", "/files/", "/images/", "/assets/"];

/** Regex source recognising a web server's directory listing (tested in the page; only the boolean comes back). */
export const LISTING_SIGNATURE = "<(title|TITLE|h1|H1)>\\s*(Index of /|Directory listing for /)|\\[To Parent Directory\\]";

export function looksLikeDirectoryListing(body: string): boolean {
  return new RegExp(LISTING_SIGNATURE).test(body.slice(0, 4096));
}

/** Database error text in a response, or null. Only the matched phrase is ever reported. */
const SQL_ERROR = /(You have an error in your SQL syntax|SQL syntax error|SQLSTATE\[\w+\]|ORA-\d{5}|PG::\w+Error|psycopg2\.\w+|syntax error at or near|unterminated quoted string|Unclosed quotation mark after the character string|quoted string not properly terminated|SQLite3?::|sqlite3\.OperationalError|near "[^"]*": syntax error|mysql_fetch_\w+|Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|JDBC\w*Exception|SequelizeDatabaseError|SqlException|SQLITE_ERROR|unrecognized token: |Warning: mysqli?_\w+|MariaDB server version for the right syntax|PostgreSQL query failed|SQL command not properly ended|Incorrect syntax near|Unknown column '[^']*' in '\w+ clause')/i;

export function sqlErrorIn(body: string): string | null {
  const m = SQL_ERROR.exec(body.slice(0, 50000));
  return m ? m[0].slice(0, 80) : null;
}

/** The harmless reflection marker: inert markup with a unique attribute. Found as an element only if not escaped. */
export function xssMarker(id: string): string {
  return `nsp${id}<b data-nsp=${id}>nsp</b>`;
}

/** The form payloads (standard and full only). Numbers get boundary values instead. */
export function formPayloads(id: string): { name: string; value: string; kind: "markup" | "sql" | "long" | "unicode" | "traversal" }[] {
  return [
    { name: "script markup", value: `${xssMarker(id)}<script>/*nsp${id}*/</script>`, kind: "markup" },
    { name: "a SQL quote (' OR '1'='1)", value: "' OR '1'='1", kind: "sql" },
    { name: "a 5,000-character text", value: "N".repeat(5000), kind: "long" },
    { name: "Unicode and right-to-left text", value: "Ünïcödé ✓ ‮txt.exe‬ 漢字 🕷", kind: "unicode" },
    { name: "a path traversal (../../etc/passwd)", value: "../../../../etc/passwd", kind: "traversal" },
  ];
}

export const NUMBER_PAYLOADS = ["-1", "99999999999999999999"];

/** Parameter names that usually hold a redirect target. */
export const REDIRECT_PARAM = /^(next|url|redirect|redirect_?url|redirect_?uri|redirect_?to|return|return_?url|return_?to|returnto|to|goto|go|dest|destination|continue|target|forward|r|u|callback|back|out|view)$/i;

/** The query parameter names of a URL. */
export function paramNames(url: string): string[] {
  try {
    return [...new Set(new URL(url).searchParams.keys())];
  } catch {
    return [];
  }
}

/** The URL with one query parameter set to `value` (others kept). */
export function withParam(url: string, name: string, value: string): string {
  const u = new URL(url);
  u.searchParams.set(name, value);
  u.hash = "";
  return u.toString();
}

/** The query parameters of a single-page app's hash route (e.g. "#/search?q=mug" gives ["q"]). */
export function hashParamNames(url: string): string[] {
  try {
    const h = new URL(url).hash;
    const i = h.indexOf("?");
    return i < 0 ? [] : [...new Set(new URLSearchParams(h.slice(i + 1)).keys())];
  } catch {
    return [];
  }
}

/** The URL with one hash-route query parameter set ("#/search?q=…"), the rest kept. */
export function withHashParam(url: string, name: string, value: string): string {
  const u = new URL(url);
  const h = u.hash.slice(1);
  const i = h.indexOf("?");
  const qs = new URLSearchParams(i < 0 ? "" : h.slice(i + 1));
  qs.set(name, value);
  u.hash = `${i < 0 ? h : h.slice(0, i)}?${qs.toString()}`;
  return u.toString();
}

const SENSITIVE_PARAM = /^(pass(word)?|passwd|pwd|pin|secret|client_?secret|token|access_?token|refresh_?token|id_?token|auth(_?token)?|api_?key|apikey|key|session(_?id)?|sessid|sid|jsessionid|phpsessid|otp|ssn|credit_?card|card_?number|cvv)$/i;

/** Sensitive query parameters in a URL (names only). */
export function sensitiveParams(url: string): string[] {
  return paramNames(url).filter((n) => SENSITIVE_PARAM.test(n));
}

/** The URL with the values of sensitive parameters replaced by "[redacted]". */
export function redactUrl(url: string): string {
  try {
    const u = new URL(url);
    for (const n of [...new Set(u.searchParams.keys())]) if (SENSITIVE_PARAM.test(n)) u.searchParams.set(n, "[redacted]");
    return u.toString().replace(/%5Bredacted%5D/g, "[redacted]");
  } catch {
    return url;
  }
}

const SENSITIVE_IN_TEXT = /([?&](?:pass(?:word)?|passwd|pwd|pin|secret|client_?secret|token|access_?token|refresh_?token|id_?token|auth(?:_?token)?|api_?key|apikey|key|session(?:_?id)?|sessid|sid|jsessionid|phpsessid|otp|ssn|credit_?card|card_?number|cvv)=)(?!\[redacted\])[^&\s"'#<>),;]+/gi;

/** Any text (title, detail, step) with the values of sensitive URL parameters replaced by "[redacted]". */
export function redactText(s: string): string {
  return s.replace(SENSITIVE_IN_TEXT, "$1[redacted]");
}

/** Storage key names (and value shapes) that suggest a credential. Runs in node for tests and is inlined in the page. */
export const STORAGE_KEY = "(token|jwt|auth|bearer|access|refresh|session|secret|api[_-]?key|credential|password)";
export const JWT_VALUE = "^eyJ[\\w-]+\\.eyJ[\\w-]+\\.";

export function storageKeyReason(key: string, value: string): string | null {
  if (new RegExp(JWT_VALUE).test(value)) return "holds a JSON Web Token";
  if (new RegExp(STORAGE_KEY, "i").test(key) && value.length >= 16) return "its name suggests a credential";
  return null;
}

/** CORS verdict for a response to a request carrying a foreign Origin. */
export function corsVerdict(probeOrigin: string, acao: string | null, acac: string | null, authenticated: boolean): { severity: Severity; problem: string } | null {
  const a = (acao ?? "").trim();
  const creds = (acac ?? "").trim().toLowerCase() === "true";
  if (!a) return null;
  if (a === probeOrigin && creds) return { severity: "critical", problem: `reflects any Origin (${probeOrigin}) in Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true` };
  if (a === "null" && creds) return { severity: "major", problem: "allows the \"null\" Origin with credentials" };
  if (a === probeOrigin) return { severity: "minor", problem: `reflects any Origin (${probeOrigin}) in Access-Control-Allow-Origin` };
  if (a === "*" && authenticated) return { severity: "minor", problem: "answers Access-Control-Allow-Origin: * on an endpoint that serves signed-in data" };
  return null;
}

/** True when a TRACE response echoes the request back (TRACE is enabled). */
export function traceEchoes(body: string, marker: string): boolean {
  return /^TRACE \S+ HTTP\/\d/m.test(body) || body.includes(marker);
}

/** A soft 404: the server answers 200 with the same page for any path. Compares with a random-path baseline. */
export function isSoft404(probe: { status: number; size: number; type: string }, baseline: { status: number; size: number; type: string } | null): boolean {
  if (!baseline || baseline.status !== 200 || probe.status !== 200) return false;
  if (probe.type.split(";")[0] !== baseline.type.split(";")[0]) return false;
  return Math.abs(probe.size - baseline.size) <= Math.max(64, baseline.size * 0.05);
}

/** At most `perSecond` probe requests per second. `now`/`sleep` are injectable for tests. */
export class Pacer {
  private last = 0;
  private gap: number;
  private now: () => number;
  constructor(perSecond = 4, now: () => number = () => Date.now()) {
    this.gap = 1000 / perSecond;
    this.now = now;
  }
  /** Milliseconds to wait before the next request may go out; reserves the slot. */
  reserve(): number {
    const t = this.now();
    const at = Math.max(t, this.last + this.gap);
    this.last = at;
    return at - t;
  }
}

/** A short human size: "1.2 KB". */
export function humanSize(n: number): string {
  return n < 1024 ? `${n} bytes` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}
