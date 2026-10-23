// Input generators: a seeded PRNG, field classification, valid values, invalid variants and monkey garbage.
import type { RawField } from "./digest.ts";

/** mulberry32: small, fast, deterministic. Same seed, same sequence. */
export function rng(seed: number): () => number {
  let a = seed >>> 0 || 0x9e3779b9;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function pick<T>(r: () => number, items: readonly T[]): T {
  return items[Math.floor(r() * items.length) % items.length]!;
}

export type FieldKind =
  | "email"
  | "password"
  | "tel"
  | "url"
  | "number"
  | "date"
  | "time"
  | "search"
  | "name"
  | "username"
  | "postcode"
  | "card"
  | "textarea"
  | "select"
  | "checkbox"
  | "radio"
  | "file"
  | "color"
  | "range"
  | "text";

/** Classifies a field from its type first, then its label/name/placeholder/autocomplete words. */
export function fieldKind(f: Pick<RawField, "type" | "label" | "name" | "placeholder" | "autocomplete">): FieldKind {
  const t = (f.type || "text").toLowerCase();
  const direct: Record<string, FieldKind> = {
    email: "email",
    password: "password",
    tel: "tel",
    url: "url",
    number: "number",
    date: "date",
    "datetime-local": "date",
    month: "date",
    time: "time",
    search: "search",
    textarea: "textarea",
    select: "select",
    checkbox: "checkbox",
    radio: "radio",
    file: "file",
    color: "color",
    range: "range",
  };
  if (direct[t]) return direct[t]!;
  const words = `${f.label} ${f.name} ${f.placeholder} ${f.autocomplete}`.toLowerCase();
  if (/e-?mail/.test(words)) return "email";
  if (/pass(word|code)|\bpin\b/.test(words)) return "password";
  if (/phone|mobile|\btel\b|cell/.test(words)) return "tel";
  if (/website|\burl\b|homepage|link/.test(words)) return "url";
  if (/card ?number|cc-number|credit/.test(words)) return "card";
  if (/zip|post ?code|postal/.test(words)) return "postcode";
  if (/\b(age|qty|quantity|amount|count|number of|price|year)\b/.test(words)) return "number";
  if (/user ?name|login|handle/.test(words)) return "username";
  if (/\bname\b|first|last|surname|full name|display/.test(words)) return "name";
  if (/search|query|\bq\b|find/.test(words)) return "search";
  if (/date|dob|birthday/.test(words)) return "date";
  return "text";
}

/** A value the field should accept. Never a password: logins are typed only from configured test accounts. */
export function validValue(kind: FieldKind, f?: Partial<Pick<RawField, "min" | "max" | "maxLength" | "options">>): string {
  switch (kind) {
    case "email":
      return "qa.tester@example.com";
    case "tel":
      return "+1 555 010 0199";
    case "url":
      return "https://example.com/";
    case "number": {
      const min = f?.min !== undefined && f.min !== "" ? Number(f.min) : NaN;
      const max = f?.max !== undefined && f.max !== "" ? Number(f.max) : NaN;
      if (!Number.isNaN(min) && !Number.isNaN(max)) return String(Math.round((min + max) / 2));
      if (!Number.isNaN(min)) return String(min + 1);
      if (!Number.isNaN(max)) return String(Math.min(max, 1));
      return "3";
    }
    case "date":
      return "2025-01-15";
    case "time":
      return "10:30";
    case "search":
      return "test";
    case "name":
      return "Ada Tester";
    case "username":
      return "qa_tester";
    case "postcode":
      return "10001";
    case "card":
      return "4242 4242 4242 4242";
    case "textarea":
      return "This is a test message written by Netras Spider.";
    case "select":
      return f?.options?.find((o) => o) ?? "";
    case "color":
      return "#336699";
    case "range":
      return f?.min || "1";
    default: {
      const v = "Test value";
      return f?.maxLength && f.maxLength > 0 ? v.slice(0, f.maxLength) : v;
    }
  }
}

export type Variant = {
  name: string; // e.g. "invalid email"
  value: string;
  /** What a correct app does: "refuse" = must show an error; "survive" = may accept or refuse, must not crash. */
  expect: "refuse" | "survive";
  /** Severity of the finding when the expectation is broken by acceptance (crashes are always critical). */
  severity: "major" | "minor";
};

export const LONG_TEXT_LENGTH = 5000;

/** Invalid and edge-case inputs for a field. The first entries are the most informative. */
export function invalidVariants(kind: FieldKind, f: Pick<RawField, "required" | "min" | "max" | "maxLength" | "pattern">): Variant[] {
  const out: Variant[] = [];
  if (f.required) out.push({ name: "empty required field", value: "", expect: "refuse", severity: "major" });
  switch (kind) {
    case "email":
      out.push({ name: "invalid email", value: "not-an-email", expect: "refuse", severity: "major" });
      out.push({ name: "email without domain", value: "tester@", expect: "refuse", severity: "minor" });
      break;
    case "url":
      out.push({ name: "invalid URL", value: "not a url", expect: "refuse", severity: "minor" });
      break;
    case "tel":
      out.push({ name: "letters in a phone number", value: "call me maybe", expect: "refuse", severity: "minor" });
      break;
    case "number":
      out.push({ name: "text in a number field", value: "abc", expect: "refuse", severity: "minor" });
      out.push({ name: "negative number", value: "-1", expect: f.min !== "" && Number(f.min) >= 0 ? "refuse" : "survive", severity: "minor" });
      out.push({ name: "huge number", value: "99999999999999999999", expect: f.max !== "" ? "refuse" : "survive", severity: "minor" });
      break;
    case "date":
      out.push({ name: "impossible date", value: "2025-02-31", expect: "survive", severity: "minor" });
      break;
    default:
      break;
  }
  if (kind !== "select" && kind !== "checkbox" && kind !== "radio" && kind !== "file" && kind !== "color" && kind !== "range") {
    out.push({ name: `very long input (${LONG_TEXT_LENGTH} characters)`, value: longText(LONG_TEXT_LENGTH), expect: "survive", severity: "minor" });
    out.push({ name: "special characters", value: `O'Brien "quoted" <b>&amp; ; -- /* */`, expect: "survive", severity: "minor" });
  }
  if (f.pattern) out.push({ name: `value not matching the pattern ${f.pattern}`, value: "!!!", expect: "refuse", severity: "minor" });
  return out;
}

export function longText(n: number): string {
  const base = "Netras Spider long input test. ";
  return base.repeat(Math.ceil(n / base.length)).slice(0, n);
}

/** Monkey garbage: long text, markup, emoji, RTL, huge and negative numbers, control characters. */
export const GARBAGE: readonly string[] = [
  longText(20000),
  "<script>alert(1)</script><img src=x onerror=alert(1)>",
  "'; DROP TABLE users; --",
  "😀🔥💥🕷️🧪 ".repeat(50),
  "مرحبا بالعالم שלום עולם",
  "-99999999999999999999",
  "1e308",
  "NaN",
  "null",
  "undefined",
  "{{7*7}} ${7*7} %s %n",
  "\u0000\u0007\u001b[31m",
  "   ",
  "Ω≈ç√∫˜µ≤≥÷ åß∂ƒ©˙∆˚¬…æ",
  "../../../../etc/passwd",
  "-1",
  "0",
  "2147483648",
];

export const MASH_KEYS: readonly string[] = ["Enter", "Escape", "Tab", "ArrowDown", "ArrowUp", "ArrowLeft", "ArrowRight", "Backspace", "Space", "PageDown", "Home", "End"];

export const SIZES = {
  desktop: { width: 1366, height: 768, mobile: false },
  tablet: { width: 768, height: 1024, mobile: true },
  phone: { width: 375, height: 667, mobile: true },
} as const;
