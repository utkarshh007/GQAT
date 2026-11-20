// Pure, unit-tested helpers for the client-side WSTG tests (OWASP WSTG 11). They recognise benign injection markers,
// classify sensitive values WITHOUT returning them, and spot dangerous source->sink patterns in page script text. No
// script is ever executed to prove a finding; these only read strings the page already contains. See
// ARCHITECTURE.md "v1.2: WSTG deep-security tests".

/** A benign, NON-script HTML marker (an inert <b> carrying data-nsp). Confirms HTML renders without running script. */
export function benignHtmlMarker(id: string): string {
  return `<b data-nsp="${id}">nsp-${id}</b>`;
}

/** A benign CSS-injection payload for a value reflected into a style context, plus the custom property to read back.
 * It only sets an inert CSS custom property, so landing it in a <style>/style= context proves injection harmlessly. */
export function cssMarkerInjection(id: string): { value: string; prop: string; expect: string } {
  const prop = `--nsp-${id}`;
  return { value: `red;${prop}:7`, prop, expect: "7" };
}

const SOURCES = [
  "location.hash",
  "location.search",
  "location.href",
  "location.pathname",
  "document.URL",
  "document.documentURI",
  "document.referrer",
  "window.name",
  "location.toString",
];
/** A "message" event handler reads attacker data from event.data; treat it as a source when present. */
const MESSAGE_SOURCE = /addEventListener\s*\(\s*['"`]message['"`]|onmessage\s*=/;

function firstPresent(text: string, needles: string[]): string | null {
  for (const n of needles) if (text.includes(n)) return n;
  return null;
}

/** A client-side DOM-XSS flow: an attacker-controllable source reaching an HTML/exec sink, found in script text. */
export function domXssFlow(script: string): { source: string; sink: string } | null {
  const sinks = [".innerHTML", ".outerHTML", "document.write", "insertAdjacentHTML", "eval(", "new Function", ".srcdoc"];
  const source = firstPresent(script, SOURCES) ?? (MESSAGE_SOURCE.test(script) ? "event.data (postMessage)" : null);
  const sink = firstPresent(script, sinks);
  return source && sink ? { source, sink } : null;
}

/** A DOM-based open-redirect flow: a source reaching a navigation sink (location.assign/replace/href=). */
export function clientRedirectFlow(script: string): { source: string; sink: string } | null {
  const source = firstPresent(script, SOURCES);
  if (!source) return null;
  if (/location\s*\.\s*(assign|replace)\s*\(/.test(script)) return { source, sink: /location\s*\.\s*replace/.test(script) ? "location.replace()" : "location.assign()" };
  if (/location\s*\.\s*href\s*=/.test(script) || /location\s*=/.test(script)) return { source, sink: "location.href =" };
  return null;
}

/** A client resource-manipulation flow: a source used to build a script/style/iframe/xhr URL the page then loads. */
export function resourceFlow(script: string): { source: string; sink: string } | null {
  const source = firstPresent(script, SOURCES);
  if (!source) return null;
  const sinks: [RegExp, string][] = [
    [/\.src\s*=/, "element.src ="],
    [/\.href\s*=/, "element.href ="],
    [/setAttribute\s*\(\s*['"`](src|href)['"`]/, "setAttribute('src'|'href')"],
    [/fetch\s*\(/, "fetch()"],
    [/new\s+XMLHttpRequest|\.open\s*\(/, "XMLHttpRequest.open()"],
    [/import\s*\(/, "dynamic import()"],
  ];
  for (const [re, label] of sinks) if (re.test(script)) return { source, sink: label };
  return null;
}

/** Insecure window.postMessage usage in script text: a wildcard target origin, and/or a handler with no origin check. */
export function insecureMessaging(script: string): { wildcardSend: boolean; noOriginCheck: boolean } {
  const wildcardSend = /postMessage\s*\(\s*[^,]+,\s*['"`]\*['"`]\s*\)/.test(script);
  const hasHandler = MESSAGE_SOURCE.test(script);
  // A safe handler compares event.origin (e.origin / event.origin / .origin !==). If a handler exists but never
  // references ".origin", it accepts messages from any site.
  const noOriginCheck = hasHandler && !/\.origin\b/.test(script);
  return { wildcardSend, noOriginCheck };
}

/** Insecure (unencrypted ws://) WebSocket endpoints referenced in script text. Secure wss:// endpoints are ignored. */
export function insecureWebSockets(script: string): string[] {
  const out: string[] = [];
  for (const m of script.matchAll(/new\s+WebSocket\s*\(\s*['"`](ws:\/\/[^'"`]+)['"`]/g)) out.push(m[1]!);
  return [...new Set(out)];
}

const CREDENTIAL_KEY = /(^|[_-])(token|jwt|auth|bearer|access|refresh|session|secret|api[_-]?key|apikey|credential|password|pwd)([_-]|$)/i;
const JWT_VALUE = /^eyJ[\w-]+\.eyJ[\w-]+\./;

function luhnOk(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0;
}

/** Classify a stored value as a KIND of sensitive/PII data, or null when it is not sensitive. Credential-style values
 * (JWTs, token-named keys) are left for the v1.1 token-in-storage check and return null here. The VALUE is never
 * returned anywhere — only the kind label, so this can run in-page and hand back a classification safely. */
export function classifySensitiveValue(key: string, value: string): string | null {
  const v = (value ?? "").trim();
  if (!v || v.length < 4) return null;
  if (CREDENTIAL_KEY.test(key) || JWT_VALUE.test(v)) return null; // credentials: handled by token-in-storage
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) return "an email address";
  // Times and dates are digits too ("lastSeen": 1763475000000, "2026-11-18"): they are not cards or phone numbers.
  if ((/^\d+(\.\d+)?$/.test(v) && (TIME_KEY.test(key) || looksLikeTimestamp(v))) || /^\d{4}-\d{2}-\d{2}([T ]|$)/.test(v)) return null;
  const digits = v.replace(/[\s-]/g, "");
  if (/^\d{13,19}$/.test(digits) && luhnOk(digits)) return "a payment-card-like number";
  // A bare number is a phone number only when the key says so; written numbers carry a + or separators.
  const dc = v.replace(/\D/g, "").length;
  if (/^[+(]?\d[\d\s().-]{7,15}$/.test(v) && dc >= 8 && dc <= 15 && (PHONE_KEY.test(key) || /[+()\s.-]/.test(v))) return "a phone number";
  if (/\b\d{1,5}\s+\w+(\s+\w+)*\s+(street|st|road|rd|avenue|ave|lane|ln|boulevard|blvd|drive|dr|court|ct|way|close|crescent)\b/i.test(v)) return "a postal address";
  // Capitalised words are as often a UI label ("Threat Intelligence") as a name: only under a name-like key.
  if (NAME_KEY.test(key) && /^[A-Z][a-z]+(\s+[A-Z][a-z'.-]+)+$/.test(v) && v.length <= 60) return "a person's full name";
  return null;
}

const TIME_KEY = /time|date|stamp|ts$|_at$|[a-z]At$|seen|expir|updated|created|last|since|until|ttl|age$/i;
const PHONE_KEY = /phone|mobile|\btel\b|telephone|msisdn|whatsapp/i;
const NAME_KEY = /name|owner|customer|person|author|member|contact|user/i;

/** A Unix time in seconds or milliseconds between 2000 and 2100. */
export function looksLikeTimestamp(v: string): boolean {
  const n = Number(v);
  return (/^\d{10}$/.test(v) && n > 9.4e8 && n < 4.1e9) || (/^\d{13}$/.test(v) && n > 9.4e11 && n < 4.1e12);
}
