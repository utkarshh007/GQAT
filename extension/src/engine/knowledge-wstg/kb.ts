// Helpers for the WSTG deep-security knowledge files. Each area file exports a Record<kind, Knowledge> built with
// `k(...)`. Reference-URL builders keep links consistent. The Knowledge type is imported type-only (no runtime cycle).
import type { Category } from "../../shared/types.ts";
import type { Knowledge } from "../knowledge.ts";

export function k(category: Category, explanation: string, impact: string, remediation: string, references: string[]): Knowledge {
  return { category, explanation, impact, remediation, references };
}

/** CWE weakness page. */
export const CWE = (id: number): string => `https://cwe.mitre.org/data/definitions/${id}.html`;
/** OWASP WSTG test page, e.g. WSTG("07-Input_Validation_Testing/05-Testing_for_SQL_Injection"). */
export const WSTG = (path: string): string => `https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/${path}`;
/** OWASP Cheat Sheet, e.g. CHEAT("SQL_Injection_Prevention_Cheat_Sheet"). */
export const CHEAT = (slug: string): string => `https://cheatsheetseries.owasp.org/cheatsheets/${slug}.html`;
/** OWASP Top 10 2021 page, e.g. TOP10("A03_2021-Injection/"). */
export const TOP10 = (slug: string): string => `https://owasp.org/Top10/${slug}`;
/** MDN docs page, e.g. MDN("Web/HTTP/Headers/Set-Cookie"). */
export const MDN = (path: string): string => `https://developer.mozilla.org/en-US/docs/${path}`;
