// Component + API: replays every recorded same-origin fetch/XHR endpoint with variations (missing fields, wrong
// types, oversized values, no credentials) and checks for 5xx, leaked stack traces and unauthenticated access.
// Replays run inside the tested page (same origin, the page's own cookies) and only for methods the level allows.
import { replayVariants, type Replay } from "../apivariants.ts";
import { leaksStackTrace } from "../outcome.ts";
import { canReplay } from "../risky.ts";
import { inScope, sameOrigin } from "../scope.ts";
import { type Session, shortUrl } from "../session.ts";
import { knownPages } from "./common.ts";

const MAX_ENDPOINTS = 30;

type ReplayResult = { status: number; body: string; error?: string; redirected?: boolean; contentType?: string };

export async function runApi(s: Session, deadline: number): Promise<void> {
  if (s.endpoints.size === 0) {
    // Nothing recorded yet: open pages so the app makes its usual calls.
    const pages = await knownPages(s, 8, deadline);
    for (const p of pages) {
      if (Date.now() > deadline - 5000 || s.endpoints.size >= 3) break;
      await s.navigate(p);
    }
  }
  const eps = [...s.endpoints.entries()].slice(0, MAX_ENDPOINTS);
  if (!eps.length) {
    s.say("API: the application made no fetch/XHR calls in scope. Nothing to replay.");
    return;
  }
  const perEndpoint = Math.max(3000, (deadline - Date.now()) / eps.length);
  for (const [key, rec] of eps) {
    if (Date.now() > deadline - 1000) return;
    if (!inScope(rec.url, s.cfg.scope)) continue;
    if (!canReplay(rec.method, rec.url, s.cfg.safety)) {
      s.skippedRisky.add(`${key} (replay of ${rec.method} not allowed at the ${s.cfg.safety} level)`);
      continue;
    }
    if (!sameOrigin(s.currentUrl, rec.url) || !inScope(s.currentUrl, s.cfg.scope)) {
      if (!(await s.navigate(rec.page && sameOrigin(rec.page, rec.url) ? rec.page : new URL(rec.url).origin + "/"))) continue;
    }
    const until = Math.min(deadline, Date.now() + perEndpoint);
    s.say(`API: replaying ${shortKey(key)}.`);
    for (const v of replayVariants(rec)) {
      if (Date.now() > until) break;
      if (!canReplay(v.method, v.url, s.cfg.safety)) continue;
      const r = await replay(s, v);
      s.actions++;
      judgeReplay(s, key, v, r);
      await s.sleep(60);
    }
  }
}

function shortKey(key: string): string {
  return key.replace(/^(\w+) https?:\/\/[^/]+/, "$1 ");
}

async function replay(s: Session, v: Replay): Promise<ReplayResult> {
  const init = {
    method: v.method,
    credentials: v.credentials,
    headers: { "X-Netras-Replay": "1", ...(v.contentType ? { "Content-Type": v.contentType } : {}) },
    ...(v.body !== undefined && v.method !== "GET" && v.method !== "HEAD" ? { body: v.body } : {}),
  };
  try {
    return await s.evaluate<ReplayResult>(
      `(async () => { try { const r = await fetch(${JSON.stringify(v.url)}, ${JSON.stringify(init)}); const t = await r.text(); return { status: r.status, body: t.slice(0, 20000), redirected: r.redirected, contentType: r.headers.get('content-type') || '' }; } catch (e) { return { status: 0, body: '', error: String(e && e.message || e) }; } })()`,
      15000,
    );
  } catch (e) {
    return { status: 0, body: "", error: (e as Error).message };
  }
}

/**
 * Whether an answer given without credentials hands out data: a JSON body with content. A page, a React Server
 * Components payload (`?_rsc=`, text/x-component: the page's code, public by design; its data comes from APIs that
 * check the sign-in) or an error object is not data.
 */
export function servesData(url: string, body: string, contentType = ""): boolean {
  if (/[?&]_rsc=/.test(url) || /text\/x-component|text\/html|javascript|text\/css|^image\//i.test(contentType)) return false;
  const b = body.trim();
  if (!b || b.startsWith("<")) return false;
  let j: unknown;
  try {
    j = JSON.parse(b);
  } catch {
    return false;
  }
  if (Array.isArray(j)) return j.length > 0;
  if (!j || typeof j !== "object") return false;
  const keys = Object.keys(j);
  return keys.length > 0 && !keys.every((k) => /^(error|errors|message|msg|status|statusCode|code|detail|success|ok|timestamp|path|requestId)$/i.test(k));
}

/** True when a response is a sign-in page (it has a password field), not data. */
export function looksLikeSignIn(body: string): boolean {
  return /<input[^>]+type=["']?password/i.test(body.slice(0, 50000));
}

export function curlFor(v: Replay): string {
  const parts = [`curl -i -X ${v.method}`];
  if (v.contentType) parts.push(`-H "Content-Type: ${v.contentType}"`);
  if (v.body !== undefined && v.method !== "GET") parts.push(`--data '${(v.body.length > 200 ? v.body.slice(0, 200) + "…" : v.body).replace(/'/g, "'\\''")}'`);
  parts.push(`"${v.url.length > 300 ? v.url.slice(0, 300) + "…" : v.url}"`);
  return parts.join(" ");
}

function judgeReplay(s: Session, key: string, v: Replay, r: ReplayResult): void {
  const ep = shortKey(key);
  const send = `Send ${v.method} ${shortUrl(v.url)}${v.body !== undefined && v.method !== "GET" ? ` with the body ${v.body.length > 120 ? v.body.slice(0, 120) + "…" : v.body}` : ""}${v.credentials === "omit" ? " without cookies" : " with the signed-in session"} (for example: ${curlFor(v)})`;
  if (r.status >= 500) {
    s.addFinding({
      severity: "critical",
      kind: "api-server-error",
      title: `API ${ep} returns ${r.status} when ${v.name}`,
      detail: `Replaying ${ep} with ${v.name} makes the server fail with HTTP ${r.status} instead of answering a 4xx validation error. Response: ${r.body.slice(0, 200).replace(/\s+/g, " ")}`,
      url: v.url,
      steps: [`Open ${s.currentUrl}`, send, `Observe HTTP ${r.status} (expected a 4xx error with a clear message).`],
      screenshot: false,
    });
  }
  const leak = r.body ? leaksStackTrace(r.body) : null;
  if (leak) {
    s.addFinding({
      severity: "major",
      kind: "api-stack-trace",
      title: `API ${ep} leaks a stack trace or internal error`,
      detail: `When ${v.name}, the response exposes implementation details ("${leak}"). Error responses should not reveal stack traces, file paths or database errors.`,
      url: v.url,
      steps: [`Open ${s.currentUrl}`, send, `Observe the response body contains "${leak}".`],
      screenshot: false,
    });
  }
  // A redirect (usually to sign-in) or a sign-in page means the endpoint did ask for credentials.
  if (v.credentials === "omit" && r.status >= 200 && r.status < 300 && !r.redirected && !looksLikeSignIn(r.body) && servesData(v.url, r.body, r.contentType) && /\/(account|profile|me|user|users|admin|settings|orders|billing)(\/|$|\?)/i.test(v.url)) {
    s.addFinding({
      severity: "info",
      kind: "api-no-auth",
      title: `API ${ep} answers without credentials`,
      detail: `The endpoint returned ${r.status} with cookies omitted. If it serves personal or account data it should require authentication.`,
      url: v.url,
      steps: [send, `Observe HTTP ${r.status} with data.`],
      screenshot: false,
    });
  }
  if (r.status === 0 && r.error && !/abort/i.test(r.error)) s.say(`API: ${ep} with ${v.name} failed at the network level (${r.error}).`);
}

