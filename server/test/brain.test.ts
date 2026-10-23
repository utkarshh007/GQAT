import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { checkAction, ClaudeBrain, createBrain, extractJson, parseModelAction, ruleDecide, ruleJudge, ruleReport } from "../src/brain.ts";
import { loadConfig } from "../src/config.ts";
import { redactText, redactUrl, sanitizeDigest } from "../src/privacy.ts";
import type { DecideRequest } from "../src/types.ts";
import { call, decideBody, fakeJpeg, page, startApp } from "./helpers.ts";

const req = (o: Record<string, unknown> = {}) => decideBody(o) as unknown as DecideRequest;

describe("rule brain: decide", () => {
  it("explore: prefers an unvisited in-scope link, then untried safe controls, then done", () => {
    assert.deepEqual(ruleDecide(req()).action, { kind: "click", target: "c1" });
    const afterLink = ruleDecide(req({ history: [{ action: { kind: "click", target: "c1" } }] }));
    assert.deepEqual(afterLink.action, { kind: "click", target: "c4" }, "skips the external link c2 and risky c3");
    const exhausted = ruleDecide(req({ history: [{ action: { kind: "click", target: "c1" } }, { action: { kind: "click", target: "c4" } }] }));
    assert.deepEqual(exhausted.action, { kind: "done" });
  });

  it("treats a visited URL as visited even if reached another way", () => {
    const r = ruleDecide(req({ history: [{ url: "https://app.test.example/projects" }] }));
    assert.deepEqual(r.action, { kind: "click", target: "c4" });
  });

  it("never picks risky controls unless the safety level is full", () => {
    const p = page({ controls: [page().controls[2]!] });
    assert.deepEqual(ruleDecide(req({ page: p })).action, { kind: "done" });
    assert.deepEqual(ruleDecide(req({ page: p, safety: "standard" })).action, { kind: "done" });
    assert.deepEqual(ruleDecide(req({ page: p, safety: "full" })).action, { kind: "click", target: "c3" });
  });

  it("follows links to origins listed in scope", () => {
    const r = ruleDecide(req({ scope: ["https://app.test.example", "https://elsewhere.example"], history: [{ action: { kind: "click", target: "c1" } }] }));
    assert.deepEqual(r.action, { kind: "click", target: "c2" });
  });

  it("functional: fills forms with valid then invalid data, skips passwords, submits only above safe", () => {
    const first = ruleDecide(req({ mode: "functional" }));
    assert.deepEqual(first.action, { kind: "type", target: "c5", text: "qa.tester@example.com" });
    const typed = [{ action: { kind: "type", target: "c5", text: "qa.tester@example.com" } }];
    const safeNext = ruleDecide(req({ mode: "functional", history: typed }));
    assert.notEqual(safeNext.action.kind, "submit", "safe level never submits");
    assert.ok(!(safeNext.action.kind === "type" && safeNext.action.target === "c6"), "never types passwords");
    const std = ruleDecide(req({ mode: "functional", safety: "standard", history: typed }));
    assert.deepEqual(std.action, { kind: "submit", formId: "f1" });
    const invalid = ruleDecide(req({ mode: "functional", safety: "standard", history: [...typed, { action: { kind: "submit", formId: "f1" } }] }));
    assert.deepEqual(invalid.action, { kind: "type", target: "c5", text: "not-an-email" });
  });

  it("ui: walks desktop, tablet and phone sizes", () => {
    assert.deepEqual(ruleDecide(req({ mode: "ui" })).action, { kind: "resize", width: 1440, height: 900 });
    const r = ruleDecide(req({ mode: "ui", history: [{ action: { kind: "resize", width: 1440, height: 900 } }] }));
    assert.deepEqual(r.action, { kind: "resize", width: 820, height: 1180 });
  });

  it("monkey: deterministic for the same run and step, never risky", () => {
    const a = ruleDecide(req({ mode: "monkey", runId: "seed-7" }));
    const b = ruleDecide(req({ mode: "monkey", runId: "seed-7" }));
    assert.deepEqual(a, b);
    for (let i = 0; i < 200; i++) {
      const r = ruleDecide(req({ mode: "monkey", runId: `m${i}` }));
      assert.ok(!(r.action.kind === "click" && (r.action.target === "c3" || r.action.target === "c2")), JSON.stringify(r.action));
      assert.equal(checkAction(r.action, req()), null, JSON.stringify(r.action));
    }
  });

  it("is done when the budget is used up", () => {
    assert.deepEqual(ruleDecide(req({ budget: { secondsLeft: 0 } })).action, { kind: "done" });
  });
});

describe("rule brain: judge and report", () => {
  it("flags blank pages, errors and error-like text; stays quiet on a healthy page", () => {
    assert.deepEqual(ruleJudge(page()), []);
    const blank = ruleJudge(page({ text: "", controls: [], forms: [] }));
    assert.equal(blank[0]?.severity, "critical");
    assert.match(blank[0]!.title, /blank/);
    const err = ruleJudge(page({ text: "500 Internal Server Error", errors: ["GET /api/x 500"] }));
    assert.ok(err.some((i) => i.severity === "critical" && /Server error/.test(i.title)));
    assert.ok(err.some((i) => /1 error reported/.test(i.title)));
    assert.ok(ruleJudge(page({ text: "Total: NaN items for undefined" })).some((i) => /Rendering artefact/.test(i.title)));
    assert.ok(ruleJudge(page({ text: "Sorry, page not found" })).some((i) => /Not-found/.test(i.title)));
  });

  it("builds a report from counts", () => {
    const s = ruleReport({ runId: "r", findings: [], stats: { pages: 3 } });
    assert.match(s, /No defects/);
    assert.match(s, /pages: 3/);
  });
});

describe("privacy", () => {
  it("redacts passwords, card numbers and tokens from text", () => {
    const t = redactText(
      "password: hunter2 card 4111 1111 1111 1111 token=abc123 Authorization: Bearer abcdefghijklmnop eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlX2hlcmU sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUV ns_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345 session 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    );
    for (const secret of ["hunter2", "4111 1111 1111 1111", "abc123", "abcdefghijklmnop", "eyJhbGci", "sk-ant-api03", "ns_live_ABCD", "9f86d081884c"]) {
      assert.ok(!t.includes(secret), `${secret} leaked: ${t}`);
    }
  });

  it("keeps ordinary numbers, UUIDs and words", () => {
    const s = "Order 12345 of 2026, id 550e8400-e29b-41d4-a716-446655440000, phone 555-0100";
    assert.equal(redactText(s), s);
    assert.equal(redactText("1234 5678 9012 3456"), "1234 5678 9012 3456", "fails Luhn, not a card");
  });

  it("redacts sensitive URL parameters and credentials", () => {
    const u = redactUrl("https://user:pw@app.test/a/very/long/path/segment1234567890abcdef?token=SECRET&page=2");
    assert.ok(!u.includes("SECRET") && !u.includes("pw@"));
    assert.match(u, /page=2/);
    assert.match(u, /segment1234567890abcdef/, "paths are kept");
  });

  it("sanitizes a whole digest", () => {
    const d = sanitizeDigest(page({ text: "Your API key is sk-live-abcdefghijklmnopqrstu", errors: ["auth failed for token=xyz"] }));
    assert.ok(!d.text.includes("abcdefghijklmnopqrstu"));
    assert.ok(!d.errors[0]!.includes("xyz"));
  });
});

describe("model output parsing", () => {
  it("extracts JSON from fenced or chatty output", () => {
    assert.deepEqual(extractJson('```json\n{"a":1}\n```'), { a: 1 });
    assert.deepEqual(extractJson('Sure! {"a":2} hope that helps'), { a: 2 });
    assert.equal(extractJson("nope"), undefined);
  });

  it("keeps only the fields of the action kind and validates strictly", () => {
    assert.deepEqual(parseModelAction({ kind: "click", target: "c1", url: "x" }), { kind: "click", target: "c1" });
    assert.equal(parseModelAction({ kind: "click" }), null);
    assert.equal(parseModelAction({ kind: "resize", width: 10.5, height: 800 }), null);
    assert.equal(parseModelAction({ kind: "teleport" }), null);
    assert.equal(parseModelAction("click"), null);
  });

  it("checkAction enforces targets, risk, scope and form submission rules", () => {
    const r = req();
    assert.equal(checkAction({ kind: "click", target: "c1" }, r), null);
    assert.match(checkAction({ kind: "click", target: "zzz" }, r)!, /unknown target/);
    assert.match(checkAction({ kind: "click", target: "c3" }, r)!, /risky/);
    assert.match(checkAction({ kind: "click", target: "c2" }, r)!, /outside the scope/);
    assert.match(checkAction({ kind: "navigate", url: "https://evil.example/" }, r)!, /outside the scope/);
    assert.equal(checkAction({ kind: "navigate", url: "/settings" }, r), null);
    assert.match(checkAction({ kind: "submit", formId: "f1" }, r)!, /safe level/);
    assert.equal(checkAction({ kind: "submit", formId: "f1" }, req({ safety: "standard" })), null);
    assert.match(checkAction({ kind: "type", target: "c6", text: "x" }, r)!, /password/);
  });
});

// ---------------------------------------------------------------------------------------------
// Claude brain with a mocked fetch
// ---------------------------------------------------------------------------------------------

type Captured = { url: string; init: RequestInit; body: any };

function mockFetch(responses: (() => Response | Promise<Response>)[]) {
  const calls: Captured[] = [];
  let i = 0;
  const fn = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init: init!, body: JSON.parse(String(init!.body)) });
    const r = responses[Math.min(i++, responses.length - 1)]!;
    return r();
  }) as typeof fetch;
  return { fn, calls };
}

const modelText = (text: string, stop = "end_turn") => () =>
  new Response(JSON.stringify({ id: "msg_1", type: "message", role: "assistant", stop_reason: stop, content: [{ type: "thinking", thinking: "" }, { type: "text", text }] }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });

const cfg = { anthropicApiKey: "test-key-not-real", model: "claude-opus-5-5", decideModel: "claude-sonnet-5-5", modelTimeoutMs: 1000, anthropicBaseUrl: "https://api.anthropic.test" };

function brainWith(responses: (() => Response | Promise<Response>)[]) {
  const m = mockFetch(responses);
  const logs: Record<string, unknown>[] = [];
  const brain = new ClaudeBrain(cfg, { fetch: m.fn, log: (e) => logs.push(e), retryDelayMs: 1 });
  return { brain, calls: m.calls, logs };
}

describe("Claude brain (mocked Messages API)", () => {
  it("uses a valid model action and sends a well-formed request", async () => {
    const { brain, calls, logs } = brainWith([modelText(JSON.stringify({ action: { kind: "click", target: "c4" }, reason: "Filters are untested" }))]);
    const r = await brain.decide(req({ page: page({ text: "Hello. password: hunter2" }) }));
    assert.deepEqual(r, { action: { kind: "click", target: "c4" }, reason: "Filters are untested" });
    assert.equal(calls.length, 1);
    const c = calls[0]!;
    assert.equal(c.url, "https://api.anthropic.test/v1/messages");
    const h = c.init.headers as Record<string, string>;
    assert.equal(h["x-api-key"], "test-key-not-real");
    assert.equal(h["anthropic-version"], "2023-06-01");
    assert.equal(c.body.model, "claude-sonnet-5-5", "decide uses NETRAS_DECIDE_MODEL");
    assert.equal(c.body.output_config.effort, "low");
    assert.equal(c.body.output_config.format.type, "json_schema");
    assert.equal(c.body.temperature, undefined);
    assert.equal(c.body.thinking, undefined);
    assert.ok(c.init.signal, "has a timeout signal");
    const prompt = JSON.stringify(c.body.messages);
    assert.ok(!prompt.includes("hunter2"), "page secrets are stripped before sending");
    assert.match(c.body.system, /expert QA engineer/);
    const logged = JSON.stringify(logs);
    assert.ok(!logged.includes("test-key-not-real") && !logged.includes("Hello"), "logs carry no key or page content");
  });

  for (const [name, text] of [
    ["not JSON", "I think you should click the filters button"],
    ["wrong shape", JSON.stringify({ next: "click c4" })],
    ["invalid action", JSON.stringify({ action: { kind: "click" }, reason: "x" })],
    ["unknown control id", JSON.stringify({ action: { kind: "click", target: "c999" }, reason: "x" })],
    ["risky control in safe mode", JSON.stringify({ action: { kind: "click", target: "c3" }, reason: "delete it" })],
    ["navigation out of scope", JSON.stringify({ action: { kind: "navigate", url: "https://evil.example/" }, reason: "x" })],
    ["submit at safe level", JSON.stringify({ action: { kind: "submit", formId: "f1" }, reason: "x" })],
  ] as const) {
    it(`falls back to the rule brain on ${name}`, async () => {
      const { brain, logs } = brainWith([modelText(text)]);
      const r = await brain.decide(req());
      assert.deepEqual(r.action, { kind: "click", target: "c1" });
      assert.match(r.reason, /rule-based fallback/);
      assert.ok(logs.some((l) => l.event === "model_output_rejected"));
    });
  }

  it("retries once on a 5xx, then succeeds", async () => {
    const { brain, calls } = brainWith([
      () => new Response("{}", { status: 529 }),
      modelText(JSON.stringify({ action: { kind: "back" }, reason: "go back" })),
    ]);
    const r = await brain.decide(req());
    assert.equal(calls.length, 2);
    assert.deepEqual(r.action, { kind: "back" });
  });

  it("gives up after two failures (timeouts / network errors) and falls back", async () => {
    const { brain, calls } = brainWith([
      () => Promise.reject(Object.assign(new Error("timed out"), { name: "TimeoutError" })),
      () => Promise.reject(new TypeError("fetch failed")),
    ]);
    const r = await brain.decide(req());
    assert.equal(calls.length, 2);
    assert.match(r.reason, /fallback/);
  });

  it("does not retry a 400 and falls back", async () => {
    const { brain, calls } = brainWith([() => new Response('{"type":"error"}', { status: 400 })]);
    const r = await brain.report({ runId: "r", findings: [], stats: {} });
    assert.equal(calls.length, 1);
    assert.match(r.summary, /No defects/);
  });

  it("falls back on a refusal", async () => {
    const { brain } = brainWith([modelText("", "refusal")]);
    const r = await brain.judge({ runId: "r", page: page({ text: "", controls: [], forms: [] }) });
    assert.match(r.issues[0]!.title, /blank/);
  });

  it("judge sends the screenshot as an image block and validates issues", async () => {
    const good = { issues: [{ severity: "major", title: "Header overlaps content", detail: "The sticky header covers the first row." }] };
    const { brain, calls } = brainWith([modelText(JSON.stringify(good))]);
    const shot = fakeJpeg(1000);
    const r = await brain.judge({ runId: "r", page: page(), screenshotBase64: shot });
    assert.deepEqual(r, good);
    const content = calls[0]!.body.messages[0].content;
    assert.deepEqual(content[0], { type: "image", source: { type: "base64", media_type: "image/jpeg", data: shot } });
    assert.equal(calls[0]!.body.model, "claude-opus-5-5");
    assert.equal(calls[0]!.body.fallbacks, "default");
  });

  it("judge falls back on issues with a bad severity", async () => {
    const { brain } = brainWith([modelText(JSON.stringify({ issues: [{ severity: "blocker", title: "x", detail: "y" }] }))]);
    const r = await brain.judge({ runId: "r", page: page() });
    assert.deepEqual(r, { issues: [] }, "rule judge finds nothing on a healthy page");
  });

  it("report uses the model's summary text and never sends screenshots", async () => {
    const { brain, calls } = brainWith([modelText("Quality is good overall; two minor layout issues on mobile should be fixed before release.")]);
    const f = { id: "f1", mode: "ui" as const, severity: "minor" as const, kind: "layout", title: "Overflow", detail: "", url: "https://a.test/", at: "x", steps: [], screenshot: "data:image/jpeg;base64,SCREENSHOTDATA" };
    const r = await brain.report({ runId: "r", findings: [f], stats: {} });
    assert.match(r.summary, /Quality is good/);
    assert.ok(!JSON.stringify(calls[0]!.body).includes("SCREENSHOTDATA"));
  });

  it("end to end: /v1/decide falls back on bad model JSON", async () => {
    const { brain } = brainWith([modelText("{broken")]);
    const app = await startApp({ brain });
    try {
      const r = await call(app, "/v1/decide", { body: decideBody() });
      assert.equal(r.status, 200);
      assert.deepEqual(r.json.action, { kind: "click", target: "c1" });
      assert.match(r.json.reason, /fallback/);
      assert.equal((await call(app, "/health", { key: null })).json.brain, "claude");
    } finally {
      await app.close();
    }
  });

  it("createBrain picks the rule brain without a key", () => {
    assert.equal(createBrain(loadConfig({})).name, "rules");
    assert.equal(createBrain(loadConfig({ ANTHROPIC_API_KEY: "x" })).name, "claude");
    assert.equal(loadConfig({}).model, "claude-opus-5-5");
    assert.equal(loadConfig({ NETRAS_MODEL: "m1" }).decideModel, "m1");
    assert.equal(loadConfig({ NETRAS_MODEL: "m1", NETRAS_DECIDE_MODEL: "m2" }).decideModel, "m2");
    assert.deepEqual(loadConfig({ ALLOWED_EXTENSION_IDS: " a , b ,," }).allowedExtensionIds, ["a", "b"]);
  });
});
