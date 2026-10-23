// Strips secrets from page content before it is sent to the model. Nothing here is stored.
import type { ActionSummary, Finding, PageDigest } from "./types.ts";

const SENSITIVE_PARAM = /(pass(word|wd|code|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth|session|sid|signature|sig|otp|pin|cvv|cvc|card)/i;

const PATTERNS: { re: RegExp; replace: string | ((m: string, ...g: string[]) => string) }[] = [
  // "password: hunter2", "api_key=abc", "token → xyz"
  {
    re: /\b(pass(?:word|wd|code|phrase)?|pwd|secret|api[_ -]?key|access[_ -]?token|auth[_ -]?token|token|otp|pin|cvv|cvc)(\s*[:=]\s*|\s+is\s+)("[^"]*"|'[^']*'|[^\s&;,]+)/gi,
    replace: (_m, label, sep) => `${label}${sep}[redacted]`,
  },
  // Authorization headers
  { re: /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g, replace: "$1 [redacted-token]" },
  // JWTs
  { re: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g, replace: "[redacted-token]" },
  // Well-known key prefixes (Anthropic, OpenAI-style, GitHub, Slack, AWS, Stripe, Netras licence keys)
  {
    re: /\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|ns_live_[A-Za-z0-9]{8,})\b/g,
    replace: "[redacted-token]",
  },
];

// Long opaque strings that mix letters and digits (session ids, hex keys, base64 secrets).
// UUIDs are left alone: they are usually record ids, not secrets. Not applied to URL paths.
const OPAQUE = /\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{32,}={0,2}/g;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Luhn check for card-number-like digit runs. */
function luhn(digits: string): boolean {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

export function redactText(input: string, opts: { opaque?: boolean } = {}): string {
  let out = input.replace(/\b\d(?:[ -]?\d){12,18}\b/g, (m) => {
    const digits = m.replace(/[ -]/g, "");
    return digits.length >= 13 && digits.length <= 19 && luhn(digits) ? "[redacted-card]" : m;
  });
  for (const { re, replace } of PATTERNS) {
    out = out.replace(re, replace as never);
  }
  if (opts.opaque !== false) {
    out = out.replace(OPAQUE, (m) => (UUID.test(m) ? m : "[redacted-token]"));
  }
  return out;
}

/** Removes the values of sensitive query parameters and any userinfo from a URL. */
export function redactUrl(input: string): string {
  try {
    const u = new URL(input);
    if (u.username || u.password) {
      u.username = "";
      u.password = "";
    }
    for (const key of [...u.searchParams.keys()]) {
      if (SENSITIVE_PARAM.test(key)) u.searchParams.set(key, "redacted");
    }
    if (u.hash && /(access_token|id_token|token)=/i.test(u.hash)) u.hash = "#redacted";
    return redactText(u.toString(), { opaque: false });
  } catch {
    return redactText(input, { opaque: false });
  }
}

export function sanitizeDigest(page: PageDigest): PageDigest {
  return {
    url: redactUrl(page.url),
    title: redactText(page.title),
    text: redactText(page.text).slice(0, 4000),
    controls: page.controls.map((c) => ({
      ...c,
      text: redactText(c.text),
      ...(c.href !== undefined ? { href: redactUrl(c.href) } : {}),
    })),
    forms: page.forms.map((f) => ({
      id: f.id,
      fields: f.fields.map((fl) => ({ ...fl, label: redactText(fl.label) })),
    })),
    errors: page.errors.map((e) => redactText(e)),
  };
}

export function sanitizeHistory(history: ActionSummary[]): ActionSummary[] {
  return history.map((h) => {
    if (typeof h === "string") return redactText(h);
    const out: Exclude<ActionSummary, string> = { ...h };
    if (out.url) out.url = redactUrl(out.url);
    if (out.outcome) out.outcome = redactText(out.outcome);
    if (out.result) out.result = redactText(out.result);
    if (typeof out.action === "string") {
      // "type c7 <text>": what was typed may be a test credential, so keep only its length.
      const typed = out.action.match(/^(type\s+\S+)\s+(.*)$/is);
      out.action = typed ? `${typed[1]} [${(typed[2] ?? "").length} chars]` : redactText(out.action);
    } else if (out.action?.kind === "type") {
      // What was typed may be a test credential: keep only its length.
      out.action = { ...out.action, text: `[${out.action.text.length} chars]` };
    }
    if (typeof out.action === "object" && out.action.kind === "navigate") out.action = { ...out.action, url: redactUrl(out.action.url) };
    return out;
  });
}

/** Limits for the plain-language fields in the report prompt: the gist is enough to write the summary. */
export const EXPLAIN_LIMIT = 600;
export const MAX_REFERENCES = 3;

/** Findings for the report prompt: secrets removed, screenshots dropped, explanations truncated. */
export function sanitizeFindings(findings: Finding[]): Omit<Finding, "screenshot">[] {
  return findings.map(({ screenshot: _s, ...f }) => {
    const out: Omit<Finding, "screenshot"> = {
      ...f,
      title: redactText(f.title),
      detail: redactText(f.detail).slice(0, 1500),
      url: redactUrl(f.url),
      steps: f.steps.slice(0, 15).map((s) => redactText(s)),
    };
    for (const key of ["explanation", "impact", "remediation"] as const) {
      const v = f[key];
      if (v !== undefined) out[key] = redactText(v, { opaque: false }).slice(0, EXPLAIN_LIMIT);
    }
    if (f.references !== undefined) out.references = f.references.slice(0, MAX_REFERENCES).map((r) => redactUrl(r).slice(0, 300));
    return out;
  });
}
