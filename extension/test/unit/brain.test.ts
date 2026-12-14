import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { flatStats, LocalBrain, localDecide, RemoteBrain, summarizeAction, validateAction } from "../../src/engine/brain.ts";
import { buildStats } from "../../src/engine/report.ts";
import type { DecideRequest, Finding, PageDigest } from "../../src/shared/types.ts";

const box = { x: 0, y: 0, w: 1, h: 1 };
const page: PageDigest = {
  url: "https://a.test/",
  title: "Home",
  text: "Welcome",
  controls: [
    { id: "n1", role: "button", text: "Delete", tag: "button", risky: true, box },
    { id: "n2", role: "button", text: "Details", tag: "button", risky: false, box },
    { id: "n3", role: "link", text: "About", tag: "a", href: "https://a.test/about", risky: false, box },
    { id: "n4", role: "link", text: "Elsewhere", tag: "a", href: "https://b.test/", risky: false, box },
  ],
  forms: [],
  errors: [],
};
const req = (history: DecideRequest["history"] = []): DecideRequest => ({ runId: "r1", mode: "explore", goal: "g", page, history, budget: { secondsLeft: 60 }, safety: "safe", scope: ["https://a.test"] });

test("local decide: safe unexplored control, then in-scope unvisited link, then done", () => {
  assert.deepEqual(localDecide(req()).action, { kind: "click", target: "n2" });
  const h1 = [{ action: summarizeAction({ kind: "click", target: "n2" }, "Details"), url: "https://a.test/" }];
  assert.deepEqual(localDecide(req(h1)).action, { kind: "navigate", url: "https://a.test/about" });
  const h2 = [...h1, { action: summarizeAction({ kind: "navigate", url: "https://a.test/about" }), url: "https://a.test/" }];
  assert.deepEqual(localDecide(req(h2)).action, { kind: "done" });
});

test("summaries are short strings; typed text is never included", () => {
  assert.equal(summarizeAction({ kind: "click", target: "c4" }, "Pricing"), "click c4 “Pricing”");
  assert.equal(summarizeAction({ kind: "type", target: "c7", text: "secret" }, "Password"), "type c7 “Password”");
});

test("validateAction refuses risky controls, unknown targets and out-of-scope URLs", () => {
  assert.match(validateAction({ kind: "click", target: "n1" }, page, ["https://a.test"])!, /risky/);
  assert.match(validateAction({ kind: "click", target: "zz" }, page, ["https://a.test"])!, /no control/);
  assert.match(validateAction({ kind: "navigate", url: "https://b.test/" }, page, ["https://a.test"])!, /outside/);
  assert.equal(validateAction({ kind: "navigate", url: "https://a.test/x" }, page, ["https://a.test"]), null);
});

test("local judge flags error screens", async () => {
  const r = await new LocalBrain().judge({ runId: "r", page: { ...page, text: "500 Internal Server Error" } });
  assert.equal(r.issues[0]!.title, "Page shows an error screen");
});

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

type Reply = { status: number; body: unknown; headers?: Record<string, string> };
function fakeFetch(handler: (url: string) => Reply) {
  const calls: { url: string; init: RequestInit }[] = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const r = handler(url);
    return new Response(JSON.stringify(r.body), { status: r.status, headers: r.headers });
  }) as typeof fetch;
  return calls;
}

test("remote brain sends exactly the documented shapes with the account session token", async () => {
  const calls = fakeFetch((url) =>
    url.endsWith("/v1/decide") ? { status: 200, body: { action: { kind: "click", target: "n2" }, reason: "r" } } : url.endsWith("/v1/judge") ? { status: 200, body: { issues: [] } } : { status: 200, body: { summary: "All good." } },
  );
  const b = new RemoteBrain("https://svc.test/", "ns_live_x", new LocalBrain());
  assert.deepEqual((await b.decide(req())).action, { kind: "click", target: "n2" });
  await b.judge({ runId: "r1", page });
  const f: Finding = { id: "f", mode: "ui", severity: "minor", kind: "k", title: "t", detail: "d", url: "u", at: "a", steps: ["s"], screenshot: "data:image/jpeg;base64,AA" };
  const stats = buildStats([f], { actions: 1, pages: 1, endpoints: 0, durationSeconds: 1 });
  assert.equal((await b.report("r1", [f], stats, ["https://a.test"])).summary, "All good.");
  assert.equal(calls[0]!.url, "https://svc.test/v1/decide");
  assert.equal((calls[0]!.init.headers as Record<string, string>).Authorization, "Bearer ns_live_x");
  assert.deepEqual(Object.keys(JSON.parse(calls[0]!.init.body as string)).sort(), ["budget", "goal", "history", "mode", "page", "runId", "safety", "scope"]);
  const report = JSON.parse(calls[2]!.init.body as string);
  assert.deepEqual(Object.keys(report).sort(), ["findings", "runId", "stats"]);
  assert.equal(report.findings[0].screenshot, undefined);
  assert.ok(Object.values(report.stats).every((v) => ["number", "string", "boolean"].includes(typeof v)));
  assert.equal(report.stats["severity.minor"], 1);
  assert.deepEqual(b.served, { decide: 1, judge: 1, report: 1 });
});

test("remote brain falls back to local rules on 402 and stays there", async () => {
  const warnings: string[] = [];
  const calls = fakeFetch(() => ({ status: 402, body: { error: "plan limit" } }));
  const b = new RemoteBrain("https://svc.test", "k", new LocalBrain(), (m) => warnings.push(m));
  assert.deepEqual((await b.decide(req())).action, { kind: "click", target: "n2" });
  await b.decide(req());
  assert.equal(calls.length, 1, "no more calls after a plan-limit refusal");
  assert.match(warnings[0]!, /plan limit/);
});

test("remote brain backs off on 429 using Retry-After", async () => {
  const warnings: string[] = [];
  const calls = fakeFetch(() => ({ status: 429, body: { error: "slow down" }, headers: { "Retry-After": "30" } }));
  const b = new RemoteBrain("https://svc.test", "k", new LocalBrain(), (m) => warnings.push(m));
  await b.decide(req());
  await b.decide(req());
  assert.equal(calls.length, 1);
  assert.match(warnings[0]!, /30 s/);
  assert.equal(b.degraded, false);
});

test("decide retries once with string history when a service build rejects object history", async () => {
  let n = 0;
  const calls = fakeFetch(() => (++n === 1 ? { status: 400, body: { error: "invalid request: history[0]: Invalid input" } } : { status: 200, body: { action: { kind: "done" }, reason: "r" } }));
  const b = new RemoteBrain("https://svc.test", "k", new LocalBrain());
  const h = [{ action: "click n2 “Details”", url: "https://a.test/", outcome: "ok" }];
  assert.deepEqual((await b.decide(req(h))).action, { kind: "done" });
  assert.deepEqual(JSON.parse(calls[1]!.init.body as string).history, ["click n2 “Details” @ https://a.test/ → ok"]);
  await b.decide(req(h));
  assert.equal(typeof JSON.parse(calls[2]!.init.body as string).history[0], "string");
});

test("flatStats is a flat map", () => {
  const s = flatStats(buildStats([], { actions: 2, pages: 1, endpoints: 0, durationSeconds: 3 }));
  assert.equal(s.actions, 2);
  assert.equal(s["mode.api"], 0);
  assert.ok(Object.keys(s).length <= 100);
});
