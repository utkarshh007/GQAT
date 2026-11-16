// Pure, unit-tested payload builders and verdict helpers for the injection-area WSTG tests. No DOM, no Session: just
// strings and booleans, so the tests stay small and the detection logic is testable in Node. Each probe stays a
// single benign marker; nothing here runs a command, decrypts data or reads a real file.

/** Shared inert markers so the demo app and the detectors agree on what "evaluated" looks like. */
export const SSRF_MARKER = "NSP-SSRF-REACHED";
export const SSI_DIRECTIVE = '<!--#echo var="NSP_SSI" -->';
export const SSI_EVALUATED = "NSP-SSI-EVALUATED";
export const SPLIT_HEADER = "x-nsp-split";

/** A well-known file signature used to prove parameter-driven file inclusion (we match it, never store the file). */
export const PASSWD_SIGNATURE = "root:.*:0:0:";
export function matchesPasswd(body: string): boolean {
  return new RegExp(PASSWD_SIGNATURE).test(body.slice(0, 8192));
}

/** Boolean-based blind SQL injection: a true-ish and a false-ish variant of the same existing value. */
export function sqliTrue(orig: string): string {
  return `${orig}' OR '1'='1`;
}
export function sqliFalse(orig: string): string {
  return `${orig}' AND '1'='2`;
}

/** A stable content-length difference between the true and false responses confirms the boolean is evaluated. The two
 * payloads are near-identical in length, so a reflected (non-vulnerable) page returns near-identical sizes; the caller
 * re-tests to require the difference is repeatable. A different status code also counts. */
export function booleanDiffers(a: { status: number; size: number }, b: { status: number; size: number }): boolean {
  if (!a.status || !b.status || a.status >= 500 || b.status >= 500) return false;
  if (a.status !== b.status) return true;
  return Math.abs(a.size - b.size) >= 40;
}

type Sized = { status: number; size: number };
const ok2xx = (r: Sized) => r.status >= 200 && r.status < 300;
/** How much larger a result must be to count as "more data": 60 bytes, or 5% of the page, whichever is larger. A page
 * that echoes its own URL (links, framework payloads) grows by the length of the extra parameter, which is not data. */
const growthNeeded = (r: Sized) => Math.max(60, Math.round(r.size * 0.05));

/** NoSQL operator injection: a bypass is confirmed when the operator variant returns a different authorisation result
 * (4xx -> 2xx) or a clearly larger result set than the untouched baseline. When a control (the same extra key without
 * an operator) is given, the operator must also beat it: if a harmless key changes the page as much, the difference
 * comes from the URL, not from a query. */
export function bypassConfirms(base: Sized, probe: Sized, control?: Sized): boolean {
  if (!probe.status || probe.status >= 500) return false;
  if (base.status >= 400 && ok2xx(probe)) return !control || !ok2xx(control);
  if (ok2xx(base) && ok2xx(probe)) {
    if (probe.size - base.size < growthNeeded(base)) return false;
    return !control || !ok2xx(control) || probe.size - control.size >= growthNeeded(control);
  }
  return false;
}

/** Command injection by timing: the probe (with a delay separator) is consistently and clearly slower than baseline. */
export function timingSuspicious(baseline: number[], probe: number[], thresholdMs = 400): boolean {
  if (baseline.length < 2 || probe.length < 2) return false;
  const base = Math.max(...baseline); // worst-case normal time
  const slow = Math.min(...probe); // best-case injected time
  return slow - base >= thresholdMs;
}

/** A benign separator payload that only causes a measurable pause server-side (never a real command). */
export function commandDelayPayload(host: string): string {
  return `${host};sleep`;
}

/** LDAP metacharacters that break out of a filter, and recognition of a surfaced LDAP error. */
export const LDAP_PAYLOAD = "*)(&(|";
const LDAP_ERROR = /(javax\.naming\.|LDAPException|LDAP: error code \d+|com\.sun\.jndi|invalid DN syntax|bad search filter|ldap_search|AcceptSecurityContext error|00002030|Protocol error)/i;
export function ldapErrorIn(body: string): string | null {
  const m = LDAP_ERROR.exec(body.slice(0, 20000));
  return m ? m[0].slice(0, 80) : null;
}

/** XPath metacharacters and recognition of a surfaced XPath error. */
export const XPATH_PAYLOAD = "' or '1'='1";
const XPATH_ERROR = /(XPathException|javax\.xml\.xpath|Expected token|Invalid (expression|XPath)|xmlXPathEval|SyntaxError: .*XPath|unterminated string literal.*xpath|org\.jaxen|XPathEvaluationException)/i;
export function xpathErrorIn(body: string): string | null {
  const m = XPATH_ERROR.exec(body.slice(0, 20000));
  return m ? m[0].slice(0, 80) : null;
}

/** ORM-specific database errors (Sequelize, TypeORM, Hibernate, Django ORM, SQLAlchemy) — distinct from the plain
 * SQL-error recognition in probes.ts, so this raises orm-injection rather than sql-error-disclosure. */
const ORM_ERROR = /(SequelizeDatabaseError|SequelizeValidationError|TypeORM|QueryFailedError|org\.hibernate\.|HibernateException|JDBCException|django\.db\.utils\.\w+Error|OperationalError at \/|sqlalchemy\.exc\.\w+Error|psycopg2\.errors\.\w+|ActiveRecord::\w+|Doctrine\\\w+|Prisma\w*Error|knex)/;
export function ormErrorIn(body: string): string | null {
  const m = ORM_ERROR.exec(body.slice(0, 20000));
  return m ? m[0].slice(0, 80) : null;
}

/** An encoded CRLF + a benign marker header, for HTTP response splitting. The CRLF is URL-encoded in the value. */
export function splitPayload(id: string): string {
  return `nsp${id}%0d%0a${SPLIT_HEADER}:${id}`;
}
/** The injected header appeared in the response = the parameter is reflected into headers unsafely. */
export function splitInjected(headers: Record<string, string>, id: string): boolean {
  const v = headers[SPLIT_HEADER];
  return !!v && v.includes(id);
}
