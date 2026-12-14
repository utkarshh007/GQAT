// v1.1: the audit and security modes, and the plain-language finding fields (category, explanation, impact,
// remediation, references).
import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { ClaudeBrain, isSecurityFinding, ruleDecide, ruleReport } from "../src/brain.ts";
import { loadConfig } from "../src/config.ts";
import { EXPLAIN_LIMIT, MAX_REFERENCES, sanitizeFindings } from "../src/privacy.ts";
import { CATEGORIES, FindingSchema, MODES, type DecideRequest, type Finding } from "../src/types.ts";
import { call, decideBody, page, startApp, type TestApp } from "./helpers.ts";

const req = (o: Record<string, unknown> = {}) => decideBody(o) as unknown as DecideRequest;

const base: Finding = { id: "f1", mode: "audit", severity: "major", kind: "missing-hsts", title: "No HSTS", detail: "Strict-Transport-Security is absent", url: "https://a.test/", at: "2026-10-23T10:00:00Z", steps: ["Open https://a.test/"] };
const explained: Finding = {
  ...base,
  category: "https-headers",
  explanation: "The site does not tell browsers to always use the secure version.",
  impact: "Logins can be read on hostile Wi-Fi.",
  remediation: "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
  references: ["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"],
};

describe("v1.1 schema", () => {
  it("knows the new modes and every category", () => {
    assert.ok(MODES.includes("audit") && MODES.includes("security"));
    assert.equal(CATEGORIES.length, 29);
    for (const c of ["https-headers", "vapt", "input-validation", "stability", "accessibility", "layout", "api", "ai-review"]) assert.ok((CATEGORIES as readonly string[]).includes(c), c);
  });

  it("accepts findings in the WSTG deep-security categories (a run that found one used to lose its summary)", () => {
    for (const category of ["injection", "client-side", "session", "authn", "authz", "logic", "crypto", "error-handling"]) {
      assert.ok(FindingSchema.safeParse({ ...base, category }).success, category);
      assert.equal(isSecurityFinding({ mode: "explore", category } as never), true, `${category} counts as security`);
    }
  });

  it("accepts findings with and without the explanation fields", () => {
    assert.ok(FindingSchema.safeParse(base).success);
    assert.ok(FindingSchema.safeParse(explained).success);
    assert.ok(FindingSchema.safeParse({ ...explained, mode: "security", category: "vapt" }).success);
  });

  it("rejects bad explanation fields", () => {
    const bad: [string, Record<string, unknown>][] = [
      ["unknown category", { category: "seo" }],
      ["explanation too long", { explanation: "x".repeat(4001) }],
      ["impact too long", { impact: "x".repeat(4001) }],
      ["remediation too long", { remediation: "x".repeat(4001) }],
      ["too many references", { references: Array.from({ length: 11 }, (_, i) => `https://r.test/${i}`) }],
      ["reference too long", { references: ["https://r.test/" + "x".repeat(500)] }],
      ["references not strings", { references: [1] }],
    ];
    for (const [name, patch] of bad) assert.equal(FindingSchema.safeParse({ ...explained, ...patch }).success, false, name);
    assert.ok(FindingSchema.safeParse({ ...explained, explanation: "x".repeat(4000), references: Array.from({ length: 10 }, (_, i) => `https://r.test/${i}`) }).success, "limits are inclusive");
  });
});

describe("v1.1 HTTP", () => {
  let app: TestApp;
  before(async () => {
    const lots = { rate: 1000, burst: 1000 };
    app = await startApp({ plan: "team", rateLimits: { decide: lots, judge: lots, report: lots, me: lots } });
  });
  after(() => app.close());

  it("decide accepts the audit and security modes", async () => {
    for (const mode of ["audit", "security"]) {
      const r = await call(app, "/v1/decide", { body: decideBody({ mode }) });
      assert.equal(r.status, 200, mode);
      assert.ok(r.json.action.kind);
    }
  });

  it("report accepts explained findings and leads with security", async () => {
    const r = await call(app, "/v1/report", {
      body: { runId: "r-v11", findings: [{ ...base, id: "a", mode: "explore", kind: "dead-link", category: "broken-links", title: "Broken link /old" }, { ...explained, id: "b" }], stats: { pages: 2 } },
    });
    assert.equal(r.status, 200);
    assert.match(r.json.summary, /Security first: 1 security issue/);
    assert.ok(r.json.summary.indexOf("No HSTS") < r.json.summary.indexOf("Broken link /old"));
  });

  it("report rejects a finding with an unknown category, naming the field", async () => {
    const r = await call(app, "/v1/report", { body: { runId: "r", findings: [{ ...explained, category: "seo" }], stats: {} } });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /findings\[0\]\.category/);
  });
});

describe("v1.1 rule brain", () => {
  it("audit visits pages like explore", () => {
    const r = ruleDecide(req({ mode: "audit" }));
    assert.deepEqual(r.action, { kind: "click", target: "c1" });
    assert.match(r.reason, /unvisited page/);
  });

  it("security prefers in-scope pages with query parameters, never risky controls", () => {
    const p = page({
      controls: [
        ...page().controls,
        { id: "q1", role: "link", text: "Search", tag: "a", href: "/search?q=shoes", risky: false, box: { x: 0, y: 0, w: 10, h: 10 } },
        { id: "q2", role: "link", text: "Offsite", tag: "a", href: "https://elsewhere.example/?a=1", risky: false, box: { x: 0, y: 0, w: 10, h: 10 } },
      ],
    });
    const r = ruleDecide(req({ mode: "security", page: p }));
    assert.deepEqual(r.action, { kind: "click", target: "q1" });
    const later = ruleDecide(req({ mode: "security", page: p, history: [{ action: { kind: "click", target: "q1" } }] }));
    assert.deepEqual(later.action, { kind: "click", target: "c1" });
    for (let i = 0; i < 5; i++) assert.notEqual((ruleDecide(req({ mode: "security", page: p, runId: `s${i}` })).action as { target?: string }).target, "c3");
  });

  it("the rule report lists security issues first, then the rest", () => {
    const s = ruleReport({
      runId: "r",
      findings: [
        { ...base, id: "1", mode: "explore", severity: "critical", kind: "js-exception", category: "stability", title: "Crash on /cart" },
        { ...base, id: "2", mode: "security", severity: "critical", kind: "reflected-xss", category: "vapt", title: "XSS in q" },
        { ...base, id: "3", severity: "minor", kind: "missing-nosniff", category: "https-headers", title: "No nosniff" },
      ],
      stats: {},
    });
    assert.match(s, /Security first: 2 security issues \(1 critical or major\)/);
    assert.ok(s.indexOf("XSS in q") < s.indexOf("No nosniff"), "security issues by severity");
    assert.ok(s.indexOf("No nosniff") < s.indexOf("Crash on /cart"), "then other issues");
    assert.match(s, /Then fix:/);
    assert.doesNotMatch(ruleReport({ runId: "r", findings: [{ ...base, mode: "explore", category: "stability" }], stats: {} }), /Security first/);
    assert.ok(isSecurityFinding({ mode: "security" }) && isSecurityFinding({ mode: "audit", category: "vapt" }) && !isSecurityFinding({ mode: "audit", category: "favicon" }));
  });
});

describe("v1.1 privacy and the Claude report prompt", () => {
  it("sanitizeFindings truncates and redacts the explanation fields", () => {
    const [f] = sanitizeFindings([
      {
        ...explained,
        explanation: "token=abcdef123456 " + "x".repeat(5000),
        impact: "y".repeat(3000),
        remediation: "Use `password: hunter2` never",
        references: ["https://r.test/a?token=secret123", "https://r.test/b", "https://r.test/c", "https://r.test/d"],
        screenshot: "data:image/jpeg;base64,AAAA",
      } as Finding,
    ]);
    assert.ok(f);
    assert.equal(f.explanation!.length, EXPLAIN_LIMIT);
    assert.ok(!f.explanation!.includes("abcdef123456"));
    assert.equal(f.impact!.length, EXPLAIN_LIMIT);
    assert.ok(!f.remediation!.includes("hunter2"));
    assert.equal(f.references!.length, MAX_REFERENCES);
    assert.ok(!f.references![0]!.includes("secret123"));
    assert.equal((f as Record<string, unknown>).screenshot, undefined);
    // Findings without the new fields stay without them.
    const [g] = sanitizeFindings([{ ...base } as Finding]);
    assert.ok(!("explanation" in g!) && !("references" in g!));
  });

  it("asks Claude for a plain-language summary that leads with security", async () => {
    const calls: { body: { system: string; messages: { content: { text: string }[] }[] } }[] = [];
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      calls.push({ body: JSON.parse(String(init.body)) });
      return new Response(JSON.stringify({ content: [{ type: "text", text: "Two security problems should be fixed first; the rest is minor." }], stop_reason: "end_turn" }), { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch;
    const brain = new ClaudeBrain({ ...loadConfig({ ANTHROPIC_API_KEY: "test-key-not-real" }), anthropicBaseUrl: "https://api.anthropic.test" }, { fetch: fetchImpl, retryDelayMs: 0 });
    const r = await brain.report({
      runId: "r",
      findings: [
        { ...base, id: "x1", mode: "explore", kind: "dead-link", category: "broken-links", title: "Broken link" },
        { ...explained, id: "x2", mode: "security", kind: "reflected-xss", category: "vapt", title: "XSS in q" },
      ],
      stats: { pages: 3 },
    });
    assert.match(r.summary, /security problems/);
    const c = calls[0]!.body;
    assert.match(c.system, /plain, everyday language/);
    assert.match(c.system, /lead with them/);
    const text = c.messages[0]!.content[0]!.text;
    assert.ok(text.indexOf("XSS in q") < text.indexOf("Broken link"), "security findings are listed first");
    assert.ok(text.includes('"impact"') && text.includes('"category":"vapt"'));
    assert.ok(!text.includes("explanation") && !text.includes("cheatsheetseries"), "explanations and references are not sent");
  });
});
