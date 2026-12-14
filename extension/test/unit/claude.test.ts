import assert from "node:assert/strict";
import { test } from "node:test";
import { isSecurityFinding, LocalBrain } from "../../src/engine/brain.ts";
import { checkAction, ClaudeBrain, explainAnthropicError, AnthropicError, looksLikeAnthropicKey, parseModelAction, parseReviews, testAnthropicKey } from "../../src/engine/claude.ts";
import { buildHtmlReport, buildStats } from "../../src/engine/report.ts";
import { brainLabel, normalizeSettings, type DecideRequest, type Finding, type PageDigest, type RunRecord, type RunStats } from "../../src/shared/types.ts";

const KEY = "sk-ant-api03-" + "x".repeat(40);

const page = (p: Partial<PageDigest> = {}): PageDigest => ({
  url: "https://shop.test/cart",
  title: "Cart",
  text: "Your cart. Promo token=abcdef123456 applied.",
  controls: [
    { id: "n1", role: "link", text: "Pricing", tag: "a", href: "https://shop.test/pricing", risky: false, box: { x: 0, y: 0, w: 10, h: 10 } },
    { id: "n2", role: "button", text: "Delete account", tag: "button", risky: true, box: { x: 0, y: 0, w: 10, h: 10 } },
    { id: "n3", role: "textbox", text: "Password", tag: "input", inputType: "password", risky: false, box: { x: 0, y: 0, w: 10, h: 10 } },
    { id: "n4", role: "link", text: "Elsewhere", tag: "a", href: "https://evil.test/", risky: false, box: { x: 0, y: 0, w: 10, h: 10 } },
  ],
  forms: [{ id: "f1", fields: [{ id: "n3", label: "Password", type: "password", required: true }] }],
  errors: [],
  ...p,
});

const req = (p: Partial<DecideRequest> = {}): DecideRequest => ({
  runId: "r1", mode: "explore", goal: "", page: page(), history: [], budget: { secondsLeft: 120 }, safety: "safe", scope: ["https://shop.test"], ...p,
});

type Call = { url: string; init: RequestInit; body: Record<string, unknown> };

/** A fake Anthropic: answers each call with the next reply in the list. */
function fakeAnthropic(replies: (Response | Error)[]) {
  const calls: Call[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    calls.push({ url, init, body: init.body ? JSON.parse(String(init.body)) : {} });
    const r = replies.shift();
    if (!r) throw new Error("no more replies");
    if (r instanceof Error) throw r;
    return r;
  }) as unknown as typeof fetch;
  return { calls, fetchImpl };
}

const text = (t: string) => new Response(JSON.stringify({ stop_reason: "end_turn", content: [{ type: "text", text: t }] }), { status: 200 });
const apiError = (status: number, type: string, message: string) => new Response(JSON.stringify({ type: "error", error: { type, message } }), { status });

function brain(replies: (Response | Error)[], model = "claude-opus-5-5") {
  const warnings: string[] = [];
  const f = fakeAnthropic(replies);
  const b = new ClaudeBrain(KEY, model, new LocalBrain(), (m) => warnings.push(m), { fetch: f.fetchImpl, retryDelayMs: 0 });
  return { b, warnings, calls: f.calls };
}

test("calls Anthropic directly, with the tester's key and the browser-access header", async () => {
  const { b, calls } = brain([text(JSON.stringify({ action: { kind: "click", target: "n1" }, reason: "see pricing" }))]);
  const r = await b.decide(req());
  assert.deepEqual(r, { action: { kind: "click", target: "n1" }, reason: "see pricing" });
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.url, "https://api.anthropic.com/v1/messages");
  const h = calls[0]!.init.headers as Record<string, string>;
  assert.equal(h["x-api-key"], KEY);
  assert.equal(h["anthropic-version"], "2023-06-01");
  assert.equal(h["anthropic-dangerous-direct-browser-access"], "true");
  assert.equal(calls[0]!.body.model, "claude-opus-5-5");
  assert.equal(b.served.decide, 1);
});

test("secrets on the page are redacted before they leave the browser", async () => {
  const { b, calls } = brain([text(JSON.stringify({ action: { kind: "done" }, reason: "x" }))]);
  await b.decide(req({ page: page({ text: `api_key=${KEY} and card 4111 1111 1111 1111` }) }));
  const sent = JSON.stringify(calls[0]!.body);
  assert.ok(!sent.includes(KEY), "the key must not be sent as page content");
  assert.ok(!sent.includes("4111 1111 1111 1111"));
  assert.match(sent, /redacted/);
});

test("an action that breaks the safety rules is not used: the built-in rules choose instead", async () => {
  for (const bad of [
    { kind: "click", target: "n2" }, // risky at "safe"
    { kind: "type", target: "n3", text: "hunter2" }, // a password field
    { kind: "navigate", url: "https://evil.test/" }, // out of scope
    { kind: "click", target: "n4" }, // a link out of scope
    { kind: "submit", formId: "f1" }, // forms are not submitted at "safe"
    { kind: "click", target: "n99" }, // not on the page
  ]) {
    const { b } = brain([text(JSON.stringify({ action: bad, reason: "x" }))]);
    const r = await b.decide(req());
    assert.match(r.reason, /rule-based fallback/, JSON.stringify(bad));
    assert.equal(b.served.decide, 0);
  }
});

test("model output is checked field by field", () => {
  assert.deepEqual(parseModelAction({ kind: "click", target: "n1", url: "https://x" }), { kind: "click", target: "n1" });
  assert.equal(parseModelAction({ kind: "resize", width: 50, height: 900 }), null);
  assert.equal(parseModelAction({ kind: "rm -rf" }), null);
  assert.equal(parseModelAction("click n1"), null);
  assert.equal(checkAction({ kind: "submit", formId: "f1" }, req({ safety: "standard" })), null);
  assert.equal(checkAction({ kind: "click", target: "n2" }, req({ safety: "full" })), null);
});

test("a key Anthropic refuses puts the rest of the run on the built-in rules, saying why, once", async () => {
  const { b, warnings, calls } = brain([apiError(401, "authentication_error", "invalid x-api-key")]);
  const r1 = await b.decide(req());
  const r2 = await b.decide(req());
  assert.match(r1.reason, /rule-based fallback/);
  assert.ok(r2.action);
  assert.equal(calls.length, 1, "no more calls after the key was refused");
  assert.equal(b.degraded, true);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0]!, /rejected the key/);
});

test("an account out of credit says so and stops calling", async () => {
  const { b, warnings } = brain([apiError(400, "invalid_request_error", "Your credit balance is too low to access the Anthropic API.")]);
  await b.decide(req());
  assert.equal(b.degraded, true);
  assert.match(warnings[0]!, /no credit/);
});

test("a busy Anthropic is retried once, then that one step falls back", async () => {
  const ok = brain([apiError(529, "overloaded_error", "Overloaded"), text(JSON.stringify({ action: { kind: "done" }, reason: "ok" }))]);
  assert.deepEqual((await ok.b.decide(req())).action, { kind: "done" });
  assert.equal(ok.calls.length, 2);

  const busy = brain([apiError(529, "overloaded_error", "Overloaded"), apiError(529, "overloaded_error", "Overloaded")]);
  assert.match((await busy.b.decide(req())).reason, /rule-based fallback/);
  assert.equal(busy.b.degraded, false, "one busy step does not end Claude for the run");
});

test("a network failure is retried once", async () => {
  const { b, calls } = brain([new TypeError("Failed to fetch"), text(JSON.stringify({ action: { kind: "back" }, reason: "r" }))]);
  assert.deepEqual((await b.decide(req())).action, { kind: "back" });
  assert.equal(calls.length, 2);
});

test("page review sends the screenshot and keeps the built-in checks' own issues", async () => {
  const issues = [{ severity: "major", title: "Price shows NaN", detail: "The total reads NaN." }];
  const { b, calls } = brain([text(JSON.stringify({ issues }))]);
  const r = await b.judge({ runId: "r1", page: page({ title: "" }), screenshot: "AAAA" });
  assert.equal(r.issues[0]!.title, "Price shows NaN");
  assert.ok(r.issues.some((i) => i.title === "Page has no title"), "the local check still reports");
  const content = calls[0]!.body.messages as { content: { type: string; source?: { data: string } }[] }[];
  assert.equal(content[0]!.content[0]!.type, "image");
  assert.equal(content[0]!.content[0]!.source!.data, "AAAA");
});

test("page review says where each problem is, so its screenshot can box it", async () => {
  const issues = [
    { severity: "major", title: "Price shows NaN", detail: "The total reads NaN.", where: "  Total: NaN " },
    { severity: "minor", title: "Layout looks off", detail: "Whole page.", where: "" },
  ];
  const { b } = brain([text(JSON.stringify({ issues }))]);
  const r = await b.judge({ runId: "r1", page: page() });
  assert.equal(r.issues[0]!.where, "Total: NaN");
  assert.equal("where" in r.issues[1]!, false, "an empty location is left out");
});

test("a malformed review is ignored rather than trusted", async () => {
  const { b } = brain([text(JSON.stringify({ issues: [{ severity: "catastrophic", title: "x", detail: "y" }] }))]);
  const r = await b.judge({ runId: "r1", page: page() });
  assert.equal(b.served.judge, 0);
  assert.ok(Array.isArray(r.issues));
});

test("the summary is written by Claude, with findings sent without screenshots", async () => {
  const { b, calls } = brain([text("The site is mostly sound, but the checkout total is wrong and must be fixed before release.")]);
  const f: Finding = { id: "f1", mode: "explore", severity: "major", kind: "judge", title: "Total is NaN", detail: "d", url: "https://shop.test/cart", at: "2026-12-09T00:00:00Z", steps: ["a"], screenshot: "data:image/jpeg;base64,BBBB" };
  const stats: RunStats = { actions: 3, pages: 2, endpoints: 0, durationSeconds: 60, bySeverity: { critical: 0, major: 1, minor: 0, info: 0 }, byMode: { explore: 1, functional: 0, ui: 0, monkey: 0, api: 0, audit: 0, security: 0 } };
  const r = await b.report("r1", [f], stats, ["https://shop.test"]);
  assert.match(r.summary, /checkout total/);
  assert.ok(!JSON.stringify(calls[0]!.body).includes("BBBB"));
});

test("Haiku 4.5 is not sent an effort setting it would reject, Haiku 5.5 is", async () => {
  const old = brain([text(JSON.stringify({ action: { kind: "done" }, reason: "x" }))], "claude-haiku-4-5");
  await old.b.decide(req());
  const oc = old.calls[0]!.body.output_config as Record<string, unknown>;
  assert.equal(oc.effort, undefined);
  assert.ok(oc.format);
  assert.equal(old.calls[0]!.body.fallbacks, undefined);
  const cur = brain([text(JSON.stringify({ action: { kind: "done" }, reason: "x" }))], "claude-haiku-5-5");
  await cur.b.decide(req());
  assert.equal((cur.calls[0]!.body.output_config as Record<string, unknown>).effort, "low");
  assert.equal(cur.calls[0]!.body.fallbacks, undefined);
});

test("Test key looks the model up, spending no tokens", async () => {
  const ok = fakeAnthropic([new Response(JSON.stringify({ id: "claude-opus-5-5", display_name: "Claude Opus 5.5" }), { status: 200 })]);
  assert.equal(await testAnthropicKey(KEY, "claude-opus-5-5", ok.fetchImpl), "Claude Opus 5.5");
  assert.equal(ok.calls[0]!.url, "https://api.anthropic.com/v1/models/claude-opus-5-5");
  assert.equal(ok.calls[0]!.init.method, undefined, "a GET");

  const bad = fakeAnthropic([apiError(401, "authentication_error", "invalid x-api-key")]);
  await assert.rejects(testAnthropicKey(KEY, "claude-opus-5-5", bad.fetchImpl), (e) => e instanceof AnthropicError && e.status === 401);
  assert.match(explainAnthropicError(new AnthropicError(404, "not_found_error", "model: x")), /cannot use that model/);
});

test("an old licence key field is dropped, and an Anthropic key saved in it is moved to its own field", () => {
  const s = normalizeSettings({ serviceUrl: "http://127.0.0.1:8787", licenceKey: ` ${KEY} `, offline: false });
  assert.equal(s.anthropicKey, KEY);
  assert.equal("licenceKey" in s, false);
  assert.equal(s.anthropicModel, "claude-opus-5-5");
  // A real licence key is simply dropped, and a key already in its own field is not overwritten.
  assert.equal("licenceKey" in normalizeSettings({ licenceKey: "ns_live_abc12345" }), false);
  assert.equal(normalizeSettings({ licenceKey: "ns_live_abc12345" }).anthropicKey, "");
  assert.equal(normalizeSettings({ licenceKey: KEY, anthropicKey: "sk-ant-api03-other" + "y".repeat(30) }).anthropicKey, "sk-ant-api03-other" + "y".repeat(30));
  assert.equal(looksLikeAnthropicKey(KEY), true);
  assert.equal(looksLikeAnthropicKey("ns_live_EXAMPLEexampleEXAMPLEexample0000"), false);
});

test("the report names the brain and model", () => {
  assert.equal(brainLabel("claude", "claude-sonnet-5-5"), "Claude (claude-sonnet-5-5), with your Anthropic key");
  assert.equal(brainLabel("netras"), "GQAT server");
  assert.equal(brainLabel("local"), "built-in rules (offline)");
});

// ---- Security: AI review of findings ----

const secFinding = (p: Partial<Finding>): Finding => ({
  id: "s1", mode: "security", severity: "critical", kind: "reflected-xss", category: "vapt", title: 'Reflected XSS: parameter "query" on /search.jsp is echoed unescaped',
  detail: 'The marker <nsp-x1y2> sent in "query" came back unescaped in the HTML body.', url: "https://shop.test/search.jsp?query=x", at: "2026-12-09T00:00:00Z", steps: ["Open /search.jsp?query=<nsp-x1y2>"], ...p,
});

test("the security review labels findings from their evidence, and only the findings it was sent", async () => {
  const reviews = [
    { id: "s1", verdict: "confirmed", note: "The marker came back unescaped in HTML, which proves the reflection." },
    { id: "s2", verdict: "doubtful", note: "The value is echoed inside a JSON string, where it cannot run." },
    { id: "ghost", verdict: "confirmed", note: "Not a finding that was sent." },
    { id: "s3", verdict: "catastrophic", note: "Not a verdict." },
  ];
  const { b, calls } = brain([text(JSON.stringify({ reviews }))]);
  const out = await b.review("r1", [secFinding({}), secFinding({ id: "s2", severity: "major" }), secFinding({ id: "s3", severity: "minor" })]);
  assert.deepEqual([...out.keys()].sort(), ["s1", "s2"]);
  assert.equal(out.get("s1")!.verdict, "confirmed");
  assert.equal(out.get("s2")!.verdict, "doubtful");
  assert.equal(out.get("s1")!.model, "claude-opus-5-5");
  assert.equal(b.served.review, 1);
  // Sent with the evidence, without screenshots or the knowledge-base text.
  const sent = JSON.stringify(calls[0]!.body);
  assert.match(sent, /came back unescaped/);
  assert.equal((calls[0]!.body.output_config as { format?: unknown }).format !== undefined, true);
});

test("a failed review changes nothing and says why", async () => {
  const { b, warnings } = brain([apiError(401, "authentication_error", "invalid x-api-key")]);
  const out = await b.review("r1", [secFinding({})]);
  assert.equal(out.size, 0);
  assert.match(warnings[0]!, /security review failed/);
});

test("at most 40 findings are reviewed, the most severe first", async () => {
  const many = Array.from({ length: 50 }, (_, i) => secFinding({ id: `s${i}`, severity: i < 45 ? "info" : "critical" }));
  const { b, calls } = brain([text(JSON.stringify({ reviews: [] }))]);
  await b.review("r1", many);
  const sent = JSON.parse(String((calls[0]!.body.messages as { content: { text: string }[] }[])[0]!.content[0]!.text).replace(/^<findings>\n|\n<\/findings>[\s\S]*$/g, "")) as { id: string }[];
  assert.equal(sent.length, 40);
  for (const id of ["s45", "s46", "s47", "s48", "s49"]) assert.ok(sent.some((f) => f.id === id), `${id} (critical) is reviewed`);
});

test("parseReviews keeps one review per sent finding and trims long notes", () => {
  const r = parseReviews({ reviews: [{ id: "a", verdict: "likely", note: "x".repeat(900) }, { id: "a", verdict: "doubtful", note: "second" }] }, new Set(["a"]));
  assert.equal(r.size, 1);
  assert.equal(r.get("a")!.verdict, "likely");
  assert.equal(r.get("a")!.note.length, 400);
  assert.equal(parseReviews("nonsense", new Set(["a"])).size, 0);
});

test("security findings are recognised by mode or by category", () => {
  assert.equal(isSecurityFinding({ mode: "security" }), true);
  assert.equal(isSecurityFinding({ mode: "audit", category: "https-headers" }), true);
  assert.equal(isSecurityFinding({ mode: "explore", category: "stability" }), false);
});

test("the report shows the AI verdict on the finding, and keeps the scanner's severity", () => {
  const f = secFinding({ aiReview: { verdict: "doubtful", note: "Echoed inside a JSON string <only>.", model: "claude-opus-5-5" } });
  const stats = buildStats([f], { actions: 1, pages: 1, endpoints: 0, durationSeconds: 60 });
  const rec: RunRecord = {
    id: "run-1", tool: "GQAT", version: "1.0.0", startedAt: "2026-12-09T00:00:00Z", endedAt: "2026-12-09T00:01:00Z",
    config: { scope: ["https://shop.test"], modes: ["security"], minutes: 1, safety: "safe", seed: 1, accounts: [] },
    brain: "claude", brainModel: "claude-opus-5-5", summary: "s", stats, coverage: { pages: [], endpoints: [], externalLinks: [], skippedRisky: [] }, findings: [f], stoppedBy: "time",
  };
  const html = buildHtmlReport(rec);
  assert.match(html, /AI: Doubtful — check by hand/);
  assert.match(html, /<th>AI Review<\/th>/);
  assert.match(html, /Echoed inside a JSON string &lt;only&gt;\./, "the note is escaped");
  assert.match(html, /Judged by claude-opus-5-5/);
  assert.match(html, /<span class="grade g-critical">CRITICAL<\/span>/, "severity unchanged");
  assert.match(html, /Claude \(claude-opus-5-5\), with your Anthropic key/);
});

test("the run log says where the tokens went, from Anthropic's own usage figures", async () => {
  const withUsage = (body: unknown, input: number, output: number) =>
    new Response(JSON.stringify({ stop_reason: "end_turn", content: [{ type: "text", text: JSON.stringify(body) }], usage: { input_tokens: input, output_tokens: output } }), { status: 200 });
  const { b } = brain([
    withUsage({ issues: [] }, 6000, 1500),
    withUsage({ issues: [] }, 6000, 1500),
    withUsage({ action: { kind: "done" }, reason: "x" }, 4000, 400),
  ]);
  await b.judge({ runId: "r1", page: page() });
  await b.judge({ runId: "r1", page: page() });
  await b.decide(req());
  assert.deepEqual(b.usage.judge, { calls: 2, input: 12000, output: 3000 });
  assert.deepEqual(b.usage.decide, { calls: 1, input: 4000, output: 400 });
  // Opus 5.5 at $4 / $20 per million: page reviews 12000*4 + 3000*20 = $0.108; decisions 4000*4 + 400*20 = $0.024.
  assert.equal(b.cost(b.usage.judge)!.toFixed(3), "0.108");
  const line = b.usageReport()!;
  assert.match(line, /^Claude usage \(claude-opus-5-5\): page reviews: 2 calls, 12\.0k in \/ 3\.0k out ≈ \$0\.11 · action decisions: 1 call, 4\.0k in \/ 400 out ≈ \$0\.02\. Total 16\.0k in \/ 3\.4k out ≈ \$0\.13/);
  assert.equal(brain([]).b.usageReport(), null, "nothing to report before any call");
});
