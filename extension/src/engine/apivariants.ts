// Variations of a recorded API request for the component + API mode. Pure, unit tested.
import { longText } from "./inputs.ts";

export type RecordedRequest = { method: string; url: string; body?: string; contentType?: string };

export type Replay = {
  name: string;
  method: string;
  url: string;
  body?: string;
  contentType?: string;
  credentials: "include" | "omit";
};

const QUERY_VALUES: [string, string][] = [
  ["empty value", ""],
  ["a single quote", "'"],
  ["markup", "<script>alert(1)</script>"],
  ["very long value", longText(3000)],
  ["negative number", "-1"],
  ["huge number", "99999999999999999999"],
  ["non-ASCII text", "Ünïcødé 😀 مرحبا"],
  ["an array-like value", "[]"],
];

/** The endpoint identity used to replay each endpoint once: method + path (+ sorted query keys). */
export function endpointKey(r: Pick<RecordedRequest, "method" | "url">): string {
  try {
    const u = new URL(r.url);
    const keys = [...new Set([...u.searchParams.keys()])].sort();
    return `${r.method.toUpperCase()} ${u.origin}${u.pathname}${keys.length ? "?" + keys.join("&") : ""}`;
  } catch {
    return `${r.method.toUpperCase()} ${r.url}`;
  }
}

function wrongType(v: unknown): unknown {
  if (typeof v === "string") return 12345;
  if (typeof v === "number") return "not-a-number";
  if (typeof v === "boolean") return "yes";
  if (Array.isArray(v)) return { unexpected: "object" };
  if (v && typeof v === "object") return "not-an-object";
  return {};
}

/** Up to `max` replays: query parameter edge cases, then JSON body field removal/wrong types/oversized values, then no credentials. */
export function replayVariants(r: RecordedRequest, max = 24): Replay[] {
  const out: Replay[] = [];
  const method = r.method.toUpperCase();
  const base = { method, contentType: r.contentType, credentials: "include" as const };
  let u: URL;
  try {
    u = new URL(r.url);
  } catch {
    return out;
  }
  const params = [...new Set([...u.searchParams.keys()])];
  for (const p of params) {
    const without = new URL(u);
    without.searchParams.delete(p);
    out.push({ ...base, name: `query parameter "${p}" removed`, url: without.toString(), body: r.body });
    for (const [label, val] of QUERY_VALUES) {
      const v = new URL(u);
      v.searchParams.set(p, val);
      out.push({ ...base, name: `query parameter "${p}" set to ${label}`, url: v.toString(), body: r.body });
    }
  }
  if (!params.length && method === "GET") {
    for (const [label, val] of QUERY_VALUES.slice(1, 4)) {
      const v = new URL(u);
      v.searchParams.set("q", val);
      out.push({ ...base, name: `unexpected query parameter "q" set to ${label}`, url: v.toString() });
    }
  }
  if (r.body !== undefined && method !== "GET") {
    let json: unknown;
    try {
      json = JSON.parse(r.body);
    } catch {
      json = undefined;
    }
    if (json && typeof json === "object" && !Array.isArray(json)) {
      const obj = json as Record<string, unknown>;
      out.push({ ...base, name: "empty JSON body", url: r.url, body: "{}", contentType: "application/json" });
      for (const k of Object.keys(obj)) {
        const { [k]: _drop, ...rest } = obj;
        out.push({ ...base, name: `field "${k}" missing`, url: r.url, body: JSON.stringify(rest), contentType: "application/json" });
        out.push({ ...base, name: `field "${k}" has the wrong type`, url: r.url, body: JSON.stringify({ ...obj, [k]: wrongType(obj[k]) }), contentType: "application/json" });
        if (typeof obj[k] === "string" || typeof obj[k] === "number") out.push({ ...base, name: `field "${k}" oversized`, url: r.url, body: JSON.stringify({ ...obj, [k]: longText(10000) }), contentType: "application/json" });
        out.push({ ...base, name: `field "${k}" set to null`, url: r.url, body: JSON.stringify({ ...obj, [k]: null }), contentType: "application/json" });
      }
      out.push({ ...base, name: "malformed JSON body", url: r.url, body: '{"broken": ', contentType: "application/json" });
    } else {
      out.push({ ...base, name: "empty body", url: r.url, body: "" });
      out.push({ ...base, name: "oversized body", url: r.url, body: longText(20000) });
    }
  }
  out.push({ method, url: r.url, body: r.body, contentType: r.contentType, credentials: "omit", name: "no credentials (cookies omitted)" });
  if (out.length <= max) return out;
  // Keep the "no credentials" check even when the list is cut.
  return [...out.slice(0, max - 1), out[out.length - 1]!];
}
