// CVSS v3.1 base scores for the report's security findings. The scanner observes a weakness on one site; it cannot
// know the site's real exposure, so each security kind carries the TYPICAL base vector of its weakness class (as
// commonly scored for web applications), and the report labels it as typical. Kinds with no meaningful typical vector
// (informational hardening items) are left unscored rather than given an invented number. Pure, unit tested.

export type CvssRating = "None" | "Low" | "Medium" | "High" | "Critical";
export type Cvss = { vector: string; score: number; rating: CvssRating };

const N = "AV:N/AC:L/PR:N/UI:N/S:U"; // remote, easy, no account, no user action: the common web case
/** Typical CVSS v3.1 base vectors (without the "CVSS:3.1/" prefix), by finding kind. */
export const TYPICAL_VECTORS: Record<string, string> = {
  // Transport and headers
  "not-https": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "no-https-redirect": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
  "missing-hsts": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
  "weak-hsts": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
  "missing-csp": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
  "weak-csp": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
  "missing-frame-protection": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
  "missing-nosniff": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
  "missing-referrer-policy": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
  "insecure-cookie": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
  "mixed-content": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
  "weak-tls": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
  // Classic web weaknesses
  clickjacking: "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
  "cors-misconfig": "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
  "reflected-xss": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
  "open-redirect": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
  "exposed-sensitive-file": `${N}/C:H/I:N/A:N`,
  "directory-listing": `${N}/C:L/I:N/A:N`,
  "trace-enabled": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
  "sql-error-disclosure": `${N}/C:L/I:N/A:N`,
  "insecure-form-action": "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
  "token-in-storage": "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
  "missing-csrf-token": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
  "sensitive-data-in-url": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
  "password-autocomplete": "AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  "api-no-auth": `${N}/C:H/I:N/A:N`,
  // Injection
  "sql-injection": `${N}/C:H/I:H/A:H`,
  "nosql-injection": `${N}/C:H/I:H/A:H`,
  "command-injection": `${N}/C:H/I:H/A:H`,
  "orm-injection": `${N}/C:H/I:H/A:H`,
  "ssi-injection": `${N}/C:H/I:H/A:H`,
  "file-inclusion": `${N}/C:H/I:N/A:N`,
  ssrf: "AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
  xxe: `${N}/C:H/I:N/A:N`,
  "xml-injection": `${N}/C:L/I:L/A:N`,
  "ldap-injection": `${N}/C:H/I:L/A:N`,
  "xpath-injection": `${N}/C:H/I:N/A:N`,
  "http-response-splitting": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
  "http-smuggling": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "parameter-pollution": `${N}/C:N/I:L/A:N`,
  "host-header-injection": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
  // Client side
  "html-injection": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
  "dom-xss": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
  "iframe-injection": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
  "client-url-redirect": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
  "css-injection": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
  "client-resource-manipulation": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
  "websocket-insecure": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
  "postmessage-insecure": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
  "web-storage-sensitive": "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
  // Sessions
  "session-fixation": "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
  "session-not-rotated": "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
  "session-not-invalidated-logout": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
  "no-session-timeout": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
  "exposed-session-id": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "weak-session-id": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "session-puzzling": "AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N",
  // Authentication
  "default-credentials": `${N}/C:H/I:H/A:H`,
  "sqli-auth-bypass": `${N}/C:H/I:H/A:H`,
  "auth-schema-bypass": `${N}/C:H/I:H/A:N`,
  "weak-lockout": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "username-enumeration": `${N}/C:L/I:N/A:N`,
  "remember-password-insecure": "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
  "browser-cache-sensitive": "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
  "weak-password-policy": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
  "weak-security-question": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "insecure-password-reset": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "alt-channel-weak-auth": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
  // Authorization
  idor: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
  "privilege-escalation": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
  "authz-bypass": `${N}/C:H/I:H/A:N`,
  "directory-traversal": `${N}/C:H/I:N/A:N`,
  "oauth-misconfig": "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
  // Business logic
  "business-logic-validation": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
  "request-forgery-logic": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
  "integrity-check-missing": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
  "timing-leak": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
  "rate-limit-missing": `${N}/C:N/I:N/A:L`,
  "workflow-bypass": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
  "unexpected-file-type-upload": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
  "malicious-file-upload": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
  "race-condition": "AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
  // Cryptography and errors
  "weak-cipher": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
  "padding-oracle": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "cleartext-submission": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "cleartext-channel": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "error-code-disclosure": `${N}/C:L/I:N/A:N`,
  "verbose-error": `${N}/C:L/I:N/A:N`,
};

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

/** CVSS v3.1 "Roundup": the smallest number with one decimal that is equal to or higher than the input. */
function roundUp(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function cvssRating(score: number): CvssRating {
  return score === 0 ? "None" : score < 4 ? "Low" : score < 7 ? "Medium" : score < 9 ? "High" : "Critical";
}

/** The CVSS v3.1 base score of a vector such as "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"; null when it is not valid. */
export function cvssBaseScore(vector: string): number | null {
  const m = Object.fromEntries(vector.replace(/^CVSS:3\.1\//, "").split("/").map((p) => p.split(":") as [string, string]));
  const av = W.AV[m.AV as keyof typeof W.AV];
  const ac = W.AC[m.AC as keyof typeof W.AC];
  const ui = W.UI[m.UI as keyof typeof W.UI];
  const [c, i, a] = [m.C, m.I, m.A].map((v) => W.CIA[v as keyof typeof W.CIA]);
  const changed = m.S === "C";
  if (m.S !== "U" && !changed) return null;
  const pr = m.PR === "N" ? 0.85 : m.PR === "L" ? (changed ? 0.68 : 0.62) : m.PR === "H" ? (changed ? 0.5 : 0.27) : undefined;
  if ([av, ac, ui, pr, c, i, a].some((v) => v === undefined)) return null;
  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av! * ac! * pr! * ui!;
  return roundUp(Math.min((changed ? 1.08 : 1) * (impact + exploitability), 10));
}

/** The typical CVSS v3.1 base score for a finding kind, or null when the kind has none. */
export function typicalCvss(kind: string): Cvss | null {
  const v = TYPICAL_VECTORS[kind];
  if (!v) return null;
  const score = cvssBaseScore(v);
  return score === null ? null : { vector: `CVSS:3.1/${v}`, score, rating: cvssRating(score) };
}
