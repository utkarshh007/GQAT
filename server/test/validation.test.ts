import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { call, decideBody, fakeJpeg, page, startApp, type TestApp } from "./helpers.ts";

describe("input validation (400)", () => {
  let app: TestApp;
  before(async () => {
    const lots = { rate: 1000, burst: 1000 };
    app = await startApp({ plan: "team", rateLimits: { decide: lots, judge: lots, report: lots, me: lots } });
  });
  after(() => app.close());

  const decideCases: [string, Record<string, unknown>, RegExp][] = [
    ["missing runId", { runId: undefined }, /runId/],
    ["bad runId characters", { runId: "run 1/../x" }, /runId: may only contain/],
    ["unknown mode", { mode: "chaos" }, /mode/],
    ["goal not a string", { goal: 42 }, /goal/],
    ["history too long", { history: Array.from({ length: 21 }, () => "clicked") }, /history: at most 20/],
    ["negative budget", { budget: { secondsLeft: -1 } }, /budget\.secondsLeft/],
    ["budget missing", { budget: undefined }, /budget/],
    ["unknown top-level field", { extra: true }, /extra|Unrecognized/i],
    ["bad safety level", { safety: "yolo" }, /safety/],
    ["history with invalid action", { history: [{ action: { kind: "fly" } }] }, /history\[0\]/],
    ["page text over 4000 chars", { page: page({ text: "a".repeat(4001) }) }, /page\.text: must be at most 4000/],
    ["page url not http(s)", { page: page({ url: "javascript:alert(1)" }) }, /page\.url: must be an absolute http\(s\) URL/],
    ["too many controls", { page: page({ controls: Array.from({ length: 121 }, (_, i) => ({ id: `c${i}`, role: "button", text: "x", tag: "button", risky: false, box: { x: 0, y: 0, w: 1, h: 1 } })) }) }, /page\.controls: at most 120/],
    ["control missing risky", { page: page({ controls: [{ id: "c1", role: "button", text: "x", tag: "button", box: { x: 0, y: 0, w: 1, h: 1 } } as never] }) }, /page\.controls\[0\]\.risky/],
    ["control box with a string", { page: page({ controls: [{ id: "c1", role: "button", text: "x", tag: "button", risky: false, box: { x: "0", y: 0, w: 1, h: 1 } } as never] }) }, /page\.controls\[0\]\.box\.x/],
    ["form field without required", { page: page({ forms: [{ id: "f", fields: [{ id: "a", label: "A", type: "text" }] }] as never }) }, /page\.forms\[0\]\.fields\[0\]\.required/],
    ["errors not strings", { page: page({ errors: [1] as never }) }, /page\.errors\[0\]/],
  ];

  for (const [name, patch, re] of decideCases) {
    it(`decide: ${name}`, async () => {
      const body = { ...decideBody(), ...patch };
      for (const k of Object.keys(patch)) if (patch[k] === undefined) delete (body as Record<string, unknown>)[k];
      const r = await call(app, "/v1/decide", { body });
      assert.equal(r.status, 400, JSON.stringify(r.json));
      assert.match(r.json.error, /^invalid request: /);
      assert.match(r.json.error, re);
    });
  }

  it("rejects a body that is not JSON, not an object, or empty", async () => {
    let r = await call(app, "/v1/decide", { rawBody: "{not json" });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /not valid JSON/);
    r = await call(app, "/v1/decide", { rawBody: "[1,2]" });
    assert.equal(r.status, 400);
    r = await call(app, "/v1/decide", { rawBody: "" , headers: { "content-type": "application/json" } });
    assert.equal(r.status, 400);
  });

  it("415 when Content-Type is not JSON", async () => {
    const r = await call(app, "/v1/decide", { rawBody: JSON.stringify(decideBody()), headers: { "content-type": "text/plain" } });
    assert.equal(r.status, 415);
  });

  it("judge: rejects non-JPEG, non-base64 and too-wide screenshots", async () => {
    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).toString("base64");
    let r = await call(app, "/v1/judge", { body: { runId: "r", page: page(), screenshot: png } });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /screenshot: must be a JPEG/);
    r = await call(app, "/v1/judge", { body: { runId: "r", page: page(), screenshot: "not base64!!" } });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /screenshot: must be base64/);
    r = await call(app, "/v1/judge", { body: { runId: "r", page: page(), screenshot: fakeJpeg(1920) } });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /at most 1280px wide \(got 1920px\)/);
  });

  it("judge: accepts a data URL screenshot and rejects a missing page", async () => {
    let r = await call(app, "/v1/judge", { body: { runId: "r", page: page(), screenshot: `data:image/jpeg;base64,${fakeJpeg(800)}` } });
    assert.equal(r.status, 200);
    r = await call(app, "/v1/judge", { body: { runId: "r" } });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /page/);
  });

  it("report: validates findings and stats", async () => {
    const f = { id: "f1", mode: "ui", severity: "minor", kind: "contrast", title: "Low contrast", detail: "", url: "https://a.test/", at: "2026-10-23T10:00:00Z", steps: [] };
    let r = await call(app, "/v1/report", { body: { runId: "r", findings: [{ ...f, severity: "blocker" }], stats: {} } });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /findings\[0\]\.severity/);
    r = await call(app, "/v1/report", { body: { runId: "r", findings: Array.from({ length: 201 }, (_, i) => ({ ...f, id: `f${i}` })), stats: {} } });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /findings: at most 200/);
    r = await call(app, "/v1/report", { body: { runId: "r", findings: [f], stats: { nested: { a: 1 } } } });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /stats\.nested/);
    r = await call(app, "/v1/report", { body: { runId: "r", findings: [f] } });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /stats/);
  });

  it("accepts string and object history entries", async () => {
    const r = await call(app, "/v1/decide", {
      body: decideBody({ history: ["clicked Projects", { action: { kind: "click", target: "c1" }, url: "https://app.test.example/projects", outcome: "ok", someFutureField: 1 }] }),
    });
    assert.equal(r.status, 200);
  });
});

it("accepts history entries in the documented shape (the action described in words)", async () => {
  const { DecideRequestSchema } = await import("../src/types.ts");
  const parsed = DecideRequestSchema.safeParse({
    runId: "run-test-1",
    mode: "explore",
    goal: "find defects",
    page: { url: "https://app.example/", title: "Home", text: "", controls: [], forms: [], errors: [] },
    budget: { secondsLeft: 60 },
    history: [{ action: "click c4 “Pricing”", url: "https://app.example/", outcome: "navigated", at: "2026-10-23T10:00:00Z" }, "navigate https://app.example/about"],
  });
  assert.equal(parsed.success, true, JSON.stringify(parsed.error?.issues));
});
