import assert from "node:assert/strict";
import { request } from "node:http";
import { after, before, describe, it } from "node:test";
import { call, decideBody, fakeJpeg, page, signIn, startApp, type TestApp } from "./helpers.ts";

const EXT_A = "a".repeat(32);
const EXT_B = "abcdefghijklmnopabcdefghijklmnop";

describe("endpoints with the rule brain", () => {
  let app: TestApp;
  before(async () => {
    app = await startApp();
  });
  after(() => app.close());

  it("GET /health needs no sign-in", async () => {
    const r = await call(app, "/health", { key: null });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { ok: true, version: "0.1.0", brain: "rules" });
  });

  it("POST /v1/decide returns an action and a reason", async () => {
    const r = await call(app, "/v1/decide", { body: decideBody() });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.action, { kind: "click", target: "c1" });
    assert.equal(typeof r.json.reason, "string");
    assert.equal(r.headers.get("content-type"), "application/json; charset=utf-8");
    assert.equal(r.headers.get("cache-control"), "no-store");
  });

  it("POST /v1/judge returns issues (with and without screenshot)", async () => {
    const broken = page({ text: "Oops! Something went wrong. TypeError: x is undefined", errors: ["Uncaught TypeError: x is undefined"] });
    const r = await call(app, "/v1/judge", { body: { runId: "run-1", page: broken, screenshot: fakeJpeg(1280), expectation: "a dashboard" } });
    assert.equal(r.status, 200);
    assert.ok(Array.isArray(r.json.issues) && r.json.issues.length >= 2);
    for (const i of r.json.issues) {
      assert.ok(["critical", "major", "minor", "info"].includes(i.severity));
      assert.equal(typeof i.title, "string");
      assert.equal(typeof i.detail, "string");
    }
    const clean = await call(app, "/v1/judge", { body: { runId: "run-1", page: page() } });
    assert.equal(clean.status, 200);
    assert.deepEqual(clean.json, { issues: [] });
  });

  it("POST /v1/report returns a summary", async () => {
    const finding = {
      id: "f1",
      mode: "explore",
      severity: "critical",
      kind: "crash",
      title: "Checkout crashes",
      detail: "500 on /checkout",
      url: "https://app.test.example/checkout",
      at: "2026-10-23T10:00:00Z",
      steps: ["Open /checkout"],
    };
    const r = await call(app, "/v1/report", {
      body: { runId: "run-1", findings: [finding, { ...finding, id: "f2", severity: "minor", title: "Small tap target" }], stats: { pages: 12, actions: 140, minutes: 10 } },
    });
    assert.equal(r.status, 200);
    assert.match(r.json.summary, /2 issues: 1 critical, 1 minor/);
    assert.match(r.json.summary, /Checkout crashes/);
    assert.match(r.json.summary, /not ready to release/);
  });

  it("meters the signed-in account's AI use", async () => {
    // decide x1 + judge x2 above (same run) = 3 actions, 1 run
    const u = app.store.usage(app.userId);
    assert.equal(u.runsThisMonth, 1);
    assert.equal(u.actionsThisMonth, 3);
  });

  it("401 without a token, with a bad one, after sign-out, or for a portal session", async () => {
    const none = await call(app, "/v1/decide", { body: decideBody(), key: null });
    assert.equal(none.status, 401);
    assert.match(none.json.error, /sign in required/);
    const bad = await call(app, "/v1/decide", { body: decideBody(), key: "sne_" + "x".repeat(40) });
    assert.equal(bad.status, 401);
    assert.match(bad.json.error, /not signed in/);
    const { token } = signIn(app, "leaver@example.test");
    assert.equal((await call(app, "/v1/decide", { body: decideBody(), key: token })).status, 200);
    app.portal.logout(token);
    assert.equal((await call(app, "/v1/decide", { body: decideBody(), key: token })).status, 401);
    // A portal (cookie) session is not accepted as a bearer token for the brain.
    const portalSession = app.portal.login("leaver@example.test", "a-long-test-password", "portal").token;
    assert.equal((await call(app, "/v1/decide", { body: decideBody(), key: portalSession })).status, 401);
  });

  it("does not meter invalid requests", async () => {
    const { token, userId } = signIn(app, "careful@example.test");
    await call(app, "/v1/decide", { body: { runId: "x" }, key: token });
    assert.equal(app.store.usage(userId).actionsThisMonth, 0);
  });

  it("404 for unknown paths and 405 for wrong methods", async () => {
    assert.equal((await call(app, "/v1/nope")).status, 404);
    const r = await call(app, "/v1/decide", { method: "GET" });
    assert.equal(r.status, 405);
    assert.equal(r.headers.get("allow"), "POST");
    assert.equal((await call(app, "/v1/me")).status, 404, "the licence endpoint is gone");
  });
});

describe("monthly ceiling", () => {
  let app: TestApp;
  before(async () => {
    app = await startApp({ limits: { runsPerMonth: 2, actionsPerMonth: 1000 } });
  });
  after(() => app.close());

  it("402 once an account's AI-assisted runs for the month are used up", async () => {
    for (const runId of ["r1", "r2"]) assert.equal((await call(app, "/v1/decide", { body: decideBody({ runId }) })).status, 200);
    const r = await call(app, "/v1/decide", { body: decideBody({ runId: "brand-new-run" }) });
    assert.equal(r.status, 402);
    assert.match(r.json.error, /monthly limit reached/);
    assert.equal(app.store.usage(app.userId).runsThisMonth, 2);
    // Another account is unaffected.
    const other = signIn(app, "other@example.test").token;
    assert.equal((await call(app, "/v1/decide", { body: decideBody({ runId: "brand-new-run" }), key: other })).status, 200);
  });
});

describe("rate limiting", () => {
  let app: TestApp;
  before(async () => {
    app = await startApp({
      rateLimits: { decide: { rate: 0.001, burst: 3 }, judge: { rate: 2, burst: 6 }, report: { rate: 1, burst: 3 } },
    });
  });
  after(() => app.close());

  it("429 with Retry-After once the burst is used, per account", async () => {
    for (let i = 0; i < 3; i++) assert.equal((await call(app, "/v1/decide", { body: decideBody() })).status, 200);
    const r = await call(app, "/v1/decide", { body: decideBody() });
    assert.equal(r.status, 429);
    assert.match(r.json.error, /rate limit/);
    assert.ok(Number(r.headers.get("retry-after")) >= 1);
    const other = signIn(app, "other@example.test").token;
    assert.equal((await call(app, "/v1/decide", { body: decideBody(), key: other })).status, 200);
  });

  it("no default route hands out more than five requests at a time", async () => {
    const fresh = await startApp();
    try {
      const results = await Promise.all(Array.from({ length: 30 }, () => call(fresh, "/v1/decide", { body: decideBody() })));
      const ok = results.filter((r) => r.status === 200).length;
      const limited = results.filter((r) => r.status === 429).length;
      // Five tokens in hand, plus whatever the bucket refills while the requests are in flight.
      assert.ok(ok >= 5 && ok <= 8, `ok=${ok}`);
      assert.equal(ok + limited, 30);
    } finally {
      await fresh.close();
    }
  });
});

describe("CORS", () => {
  let open: TestApp;
  let locked: TestApp;
  before(async () => {
    open = await startApp();
    locked = await startApp({ config: { allowedExtensionIds: [EXT_A] } });
  });
  after(async () => {
    await open.close();
    await locked.close();
  });

  it("allows any chrome-extension origin when no allowlist is set", async () => {
    const r = await call(open, "/v1/decide", { body: decideBody(), headers: { origin: `chrome-extension://${EXT_B}` } });
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("access-control-allow-origin"), `chrome-extension://${EXT_B}`);
    assert.equal(r.headers.get("vary"), "Origin");
  });

  it("allows a Firefox extension (moz-extension://<install UUID>) and refuses look-alikes", async () => {
    const ff = "moz-extension://1b2c3d4e-0000-4abc-8def-0123456789ab";
    const r = await call(open, "/v1/decide", { body: decideBody(), headers: { origin: ff } });
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("access-control-allow-origin"), ff);
    const bad = await call(open, "/v1/decide", { body: decideBody(), headers: { origin: "moz-extension://evil.example" } });
    assert.equal(bad.headers.get("access-control-allow-origin"), null);
  });

  it("answers preflight requests", async () => {
    const res = await fetch(open.url + "/v1/decide", {
      method: "OPTIONS",
      headers: {
        origin: `chrome-extension://${EXT_A}`,
        "access-control-request-method": "POST",
        "access-control-request-headers": "authorization, content-type",
      },
    });
    assert.equal(res.status, 204);
    assert.equal(res.headers.get("access-control-allow-origin"), `chrome-extension://${EXT_A}`);
    assert.match(res.headers.get("access-control-allow-headers") ?? "", /Authorization/);
    assert.match(res.headers.get("access-control-allow-methods") ?? "", /POST/);
  });

  it("rejects web origins and malformed extension origins", async () => {
    for (const origin of ["https://evil.example", "http://localhost:3000", "chrome-extension://short", `moz-extension://${EXT_A}`, "null"]) {
      const r = await call(open, "/v1/decide", { body: decideBody(), headers: { origin } });
      assert.equal(r.status, 403, origin);
      assert.equal(r.headers.get("access-control-allow-origin"), null);
    }
    const pre = await fetch(open.url + "/v1/decide", { method: "OPTIONS", headers: { origin: "https://evil.example" } });
    assert.equal(pre.status, 403);
  });

  it("enforces ALLOWED_EXTENSION_IDS when set", async () => {
    assert.equal((await call(locked, "/v1/decide", { body: decideBody(), headers: { origin: `chrome-extension://${EXT_A}` } })).status, 200);
    assert.equal((await call(locked, "/v1/decide", { body: decideBody(), headers: { origin: `chrome-extension://${EXT_B}` } })).status, 403);
  });

  it("allows requests without an Origin header (server-to-server, curl)", async () => {
    const r = await call(locked, "/v1/decide", { body: decideBody() });
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("access-control-allow-origin"), null);
  });
});

describe("body limit", () => {
  let app: TestApp;
  before(async () => {
    app = await startApp();
  });
  after(() => app.close());

  it("accepts a judge request with a ~1.3 MB screenshot", async () => {
    const header = Buffer.from(fakeJpeg(1024), "base64");
    const jpeg = Buffer.concat([header.subarray(0, header.length - 2), Buffer.alloc(1_000_000, 7), Buffer.from([0xff, 0xd9])]);
    const r = await call(app, "/v1/judge", { body: { runId: "r", page: page(), screenshot: jpeg.toString("base64") } });
    assert.equal(r.status, 200);
  });

  it("413 when Content-Length is over 2 MB", async () => {
    const r = await call(app, "/v1/decide", { rawBody: JSON.stringify({ pad: "x".repeat(2 * 1024 * 1024) }) });
    assert.equal(r.status, 413);
    assert.match(r.json.error, /too large/);
  });

  it("413 for an oversized chunked upload without Content-Length", async () => {
    const url = new URL(app.url + "/v1/decide");
    const status = await new Promise<number>((resolve, reject) => {
      const req = request(
        {
          host: url.hostname,
          port: url.port,
          path: url.pathname,
          method: "POST",
          headers: { authorization: `Bearer ${app.key}`, "content-type": "application/json", "transfer-encoding": "chunked" },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on("error", reject);
      const chunk = "x".repeat(64 * 1024);
      let sent = 0;
      const pump = (): void => {
        while (sent < 3 * 1024 * 1024) {
          sent += chunk.length;
          if (!req.write(chunk)) {
            req.once("drain", pump);
            return;
          }
        }
        req.end();
      };
      pump();
    });
    assert.equal(status, 413);
  });
});
