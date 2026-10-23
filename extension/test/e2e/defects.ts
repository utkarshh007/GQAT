// The demo app's planted defects (see ../../../demo-app/DEFECTS.md) and how to recognise each in the findings.
import type { Finding } from "../../src/shared/types.ts";

export type Defect = { id: number; name: string; match: (f: Finding) => boolean };

const path = (f: Finding) => {
  try {
    return new URL(f.url).pathname;
  } catch {
    return f.url;
  }
};
const text = (f: Finding) => `${f.title} ${f.detail}`;

/** The original ten (explore, functional, ui, api). */
export const DEFECTS: Defect[] = [
  { id: 1, name: "Button that throws a JS exception (Dashboard > Refresh stats)", match: (f) => f.kind === "js-exception" && /statsCache|reading 'total'|total/.test(text(f)) },
  { id: 2, name: "Link to a 404 page (/pricing.html)", match: (f) => f.kind === "dead-link" && /pricing/.test(f.url + f.title) },
  { id: 3, name: "API returns 500 on a particular input (/api/search with a quote)", match: (f) => /server-error|api-server-error/.test(f.kind) && /\/api\/search/.test(text(f) + f.url) },
  { id: 4, name: "Form accepts an invalid email (Newsletter)", match: (f) => f.kind === "form-accepts-invalid" && /email/i.test(f.title) },
  { id: 5, name: "Form crashes on very long input (Profile > Display name)", match: (f) => (f.kind === "form-crash" && /long input/i.test(f.title)) || (/server-error|api-server-error/.test(f.kind) && /\/api\/profile/.test(text(f) + f.url)) },
  { id: 6, name: "Page wider than a phone screen (Gallery promo banner)", match: (f) => f.kind === "horizontal-overflow" && /gallery/.test(path(f) + f.title) },
  { id: 7, name: "Image without alt text (Gallery teapot)", match: (f) => f.kind === "img-no-alt" && /gallery/.test(path(f) + f.title) },
  { id: 8, name: "Unlabelled input (Newsletter > Company)", match: (f) => f.kind === "unlabelled-field" && /newsletter/.test(path(f) + f.title) },
  { id: 9, name: "Button that does nothing (Dashboard > Export CSV)", match: (f) => f.kind === "dead-control" && /export csv/i.test(f.title) },
  { id: 10, name: "Slow page > 3 s (/reports.html)", match: (f) => f.kind === "slow-page" && /reports/.test(f.url + f.title) },
];

/** The v1.1 site audit and security defects (audit and security modes). */
export const NEW_DEFECTS: Defect[] = [
  { id: 11, name: "X-Powered-By header discloses the stack", match: (f) => f.kind === "powered-by-disclosure" && /PHP\/7\.4\.3/.test(text(f)) },
  { id: 12, name: "Server header discloses the version", match: (f) => f.kind === "server-version-disclosure" && /Apache\/2\.4\.41/.test(text(f)) },
  { id: 13, name: "No Content-Security-Policy (site-wide)", match: (f) => f.kind === "missing-csp" },
  { id: 14, name: "No X-Frame-Options / frame-ancestors (site-wide)", match: (f) => f.kind === "missing-frame-protection" },
  { id: 15, name: "No X-Content-Type-Options: nosniff (site-wide)", match: (f) => f.kind === "missing-nosniff" },
  { id: 16, name: "Session-like cookie without HttpOnly (session_id)", match: (f) => f.kind === "insecure-cookie" && /session_id/.test(f.title) },
  { id: 17, name: "Page without a <title> (/help.html)", match: (f) => f.kind === "missing-title" && /help/.test(f.url) },
  { id: 18, name: "Two pages share a title (/about.html, /terms.html)", match: (f) => f.kind === "duplicate-title" && /about/.test(f.detail) && /terms/.test(f.detail) },
  { id: 19, name: "Broken favicon link (/help.html)", match: (f) => f.kind === "broken-favicon" && /help/.test(f.url) },
  { id: 20, name: "robots.txt reveals /admin", match: (f) => f.kind === "robots-reveals-paths" && /\/admin/.test(text(f)) },
  { id: 21, name: "No sitemap", match: (f) => f.kind === "missing-sitemap" },
  { id: 22, name: "Broken icon image (home, /icons/truck.svg)", match: (f) => f.kind === "broken-icon" && /truck/.test(text(f)) },
  { id: 23, name: "Logo not clickable (/about.html)", match: (f) => f.kind === "logo-not-clickable" && /about/.test(f.url) },
  { id: 24, name: "No privacy policy link", match: (f) => f.kind === "missing-privacy-policy" },
  { id: 25, name: "Cookie policy link is broken (/cookie-policy.html)", match: (f) => f.kind === "broken-policy-link" && /cookie-policy/.test(text(f)) },
  { id: 26, name: "Cookie banner without a reject option", match: (f) => f.kind === "no-reject-option" },
  { id: 27, name: "_ga set before consent", match: (f) => f.kind === "tracking-before-consent" && /_ga/.test(text(f)) },
  { id: 28, name: "Misaligned footer (/terms.html)", match: (f) => f.kind === "header-footer-misaligned" && /terms/.test(f.url) },
  { id: 29, name: "Firefox is turned away (home page)", match: (f) => f.kind === "browser-blocked" && /Firefox/.test(text(f)) },
  { id: 30, name: "Reflected XSS in /find?q=", match: (f) => (f.kind === "reflected-xss" || f.kind === "input-reflected-unescaped") && /\/find|"q"/.test(text(f) + f.url) },
  { id: 31, name: "Open redirect /go?next=", match: (f) => f.kind === "open-redirect" && /\/go/.test(text(f)) },
  { id: 32, name: "Readable /.env", match: (f) => f.kind === "exposed-sensitive-file" && /\/\.env/.test(f.title) },
  { id: 33, name: "Directory listing at /backup/", match: (f) => f.kind === "directory-listing" && /\/backup\//.test(f.title) },
  { id: 34, name: "SQL error on a quote in /product?id=", match: (f) => f.kind === "sql-error-disclosure" && /\/product/.test(text(f)) },
  { id: 35, name: "Token kept in localStorage (auth_token)", match: (f) => f.kind === "token-in-storage" && /auth_token/.test(f.title) },
  { id: 36, name: "Broken external link (partner site /discontinued)", match: (f) => f.kind === "broken-external-link" && /discontinued/.test(text(f)) },
  { id: 37, name: "CORS trusts any origin with credentials (/api/me)", match: (f) => f.kind === "cors-misconfig" && /\/api\/me/.test(text(f) + f.url) },
  { id: 38, name: "Clickjacking: interactive pages can be framed", match: (f) => f.kind === "clickjacking" },
  { id: 39, name: "Token in a URL (/track?token=)", match: (f) => f.kind === "sensitive-data-in-url" && /token/.test(f.title) },
];

/** Things that look bad but are fine: none of these may be reported. */
export const TRAPS: Defect[] = [
  { id: 4, name: "/.git/config answers a proper 404 (not exposed)", match: (f) => f.kind === "exposed-sensitive-file" && /\.git/.test(text(f)) },
  { id: 5, name: "/echo escapes its input (not XSS)", match: (f) => /reflected-xss|input-reflected-unescaped/.test(f.kind) && /\/echo/.test(text(f) + f.url) },
  { id: 6, name: "/static/ answers 403 (not a directory listing)", match: (f) => f.kind === "directory-listing" && /\/static\/|\/uploads\//.test(text(f)) },
  { id: 7, name: "TRACE is not echoed (not enabled)", match: (f) => f.kind === "trace-enabled" },
];

export function score(findings: Finding[], list: Defect[] = DEFECTS): { found: { defect: Defect; by: Finding }[]; missed: Defect[] } {
  const found: { defect: Defect; by: Finding }[] = [];
  const missed: Defect[] = [];
  for (const d of list) {
    const by = findings.find(d.match);
    if (by) found.push({ defect: d, by });
    else missed.push(d);
  }
  return { found, missed };
}
