import assert from "node:assert/strict";
import { test } from "node:test";
import { buildChecks, CATEGORY_GROUPS, CATEGORY_ORDER, enrichFinding, KNOWLEDGE } from "../../src/engine/knowledge.ts";
import { buildHtmlReport, buildStats, checksOf, escapeHtml, localSummary, modeName, orderedFindings, reportFileName, richText } from "../../src/engine/report.ts";
import type { Finding, RunRecord } from "../../src/shared/types.ts";

// Old-style findings: no category or explanations (as stored before v1.1).
const findings: Finding[] = [
  { id: "f1", mode: "explore", severity: "critical", kind: "server-error", title: "API <script> returned 500", detail: "Bad & broken", url: "https://a.test/x", at: "2026-01-01T00:00:00.000Z", steps: ["Open https://a.test/", 'Click the button "Go"'], screenshot: "data:image/jpeg;base64,AAAA" },
  { id: "f2", mode: "ui", severity: "minor", kind: "img-no-alt", title: "1 image(s) without alt text", detail: "d", url: "https://a.test/g", at: "2026-01-01T00:00:01.000Z", steps: ["Open", "Observe"] },
];

const record = (fs: Finding[] = findings, extra: Partial<RunRecord> = {}): RunRecord => {
  const stats = buildStats(fs, { actions: 10, pages: 3, endpoints: 2, durationSeconds: 125.4 });
  return {
    id: "run-1",
    tool: "SpiderNetra",
    version: "1.0.0",
    startedAt: "2026-01-01T00:00:00.000Z",
    endedAt: "2026-01-01T00:02:05.000Z",
    config: { scope: ["https://a.test"], modes: ["explore", "ui"], minutes: 2, safety: "safe", seed: 1, accounts: [{ role: "admin", loginUrl: "https://a.test/login", username: "qa@a.test" }] },
    brain: "local",
    summary: localSummary(fs, stats, ["https://a.test"]),
    stats,
    coverage: { pages: ["https://a.test/"], endpoints: ["GET https://a.test/api"], externalLinks: ["https://x.test/"], skippedRisky: ['button "Delete" on /'] },
    findings: fs,
    stoppedBy: "time",
    ...extra,
  };
};

// A v1.1 record: audit + security findings, enriched at creation, checks and button coverage recorded.
const newFindings: Finding[] = (
  [
    { id: "n1", mode: "security", severity: "critical", kind: "reflected-xss", title: "Query parameter q is reflected as markup", detail: "Marker nsp<\"'> came back unescaped\non /search", url: "https://a.test/search?q=x", at: "2026-01-01T00:00:02.000Z", steps: ["Open /search?q=nsp<\"'>"] },
    { id: "n2", mode: "audit", severity: "major", kind: "missing-hsts", title: "No HSTS header", detail: "Strict-Transport-Security is not sent", url: "https://a.test/", at: "2026-01-01T00:00:03.000Z", steps: ["Open https://a.test/", "Inspect the response headers"] },
    { id: "n3", mode: "audit", severity: "minor", kind: "missing-favicon", title: "No favicon", detail: "/favicon.ico returns 404", url: "https://a.test/", at: "2026-01-01T00:00:04.000Z", steps: ["Open https://a.test/favicon.ico"], references: ["javascript:alert(1)", "https://ok.test/ref"] },
    { id: "n4", mode: "explore", severity: "major", kind: "dead-control", title: "Button “Save” does nothing", detail: "No navigation, request or DOM change", url: "https://a.test/settings", at: "2026-01-01T00:00:05.000Z", steps: ["Open /settings", "Click Save"] },
  ] satisfies Finding[]
).map((f) => enrichFinding(f));

const newRecord = (): RunRecord =>
  record(newFindings, {
    config: { scope: ["https://a.test"], modes: ["explore", "audit", "security"], minutes: 5, safety: "safe", seed: 2, accounts: [] },
    checks: buildChecks(newFindings, ["https-headers", "favicon", "buttons", "vapt", "robots", "input-validation"], { robots: "robots.txt found" }),
    coverage: {
      pages: ["https://a.test/", "https://a.test/settings"],
      endpoints: [],
      externalLinks: [],
      skippedRisky: [],
      buttons: [
        { page: "https://a.test/settings", label: "Save", result: "no-effect" },
        { page: "https://a.test/settings", label: "<b>Delete</b>", result: "skipped-risky" },
      ],
    },
  });

/** Every in-page link target exists as an id, and ids are unique. */
function assertAnchors(html: string): void {
  const all = [...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]!);
  const ids = new Set(all);
  assert.equal(ids.size, all.length, "ids are unique");
  const hrefs = [...html.matchAll(/href="#([^"]*)"/g)].map((m) => m[1]!);
  assert.ok(hrefs.length > 5, "has in-page links");
  for (const h of hrefs) assert.ok(ids.has(h), `anchor #${h} has a matching id`);
}

test("stats count by severity and mode", () => {
  const s = buildStats(findings, { actions: 1, pages: 1, endpoints: 0, durationSeconds: 1.6 });
  assert.equal(s.bySeverity.critical, 1);
  assert.equal(s.bySeverity.major, 0);
  assert.equal(s.byMode.ui, 1);
  assert.equal(s.byMode.api, 0);
  assert.equal(s.byMode.audit, 0);
  assert.equal(s.byMode.security, 0);
  assert.equal(s.durationSeconds, 2);
});

test("mode names include the new modes", () => {
  assert.equal(modeName("audit"), "Site audit");
  assert.equal(modeName("security"), "Security");
});

test("local summary mentions counts and the worst issue", () => {
  const r = record();
  assert.match(r.summary, /2 distinct issues/);
  assert.match(r.summary, /1 critical issue needs attention/);
  assert.match(r.summary, /API <script> returned 500/);
  assert.doesNotMatch(r.summary, /Security first/);
  assert.match(localSummary([], r.stats, ["https://a.test"]), /No defects were found/);
});

test("local summary leads with security issues and mentions the checks", () => {
  const r = newRecord();
  const s = localSummary(newFindings, r.stats, ["https://a.test"], r.checks);
  assert.match(s, /Security first: 2 security issues were found \(2 critical or major\)/);
  assert.ok(s.indexOf("Query parameter q") < s.indexOf("Button “Save”"), "security issues come before others");
  assert.match(s, /Of the 16 site checks, \d+ passed, 4 found issues, \d+ were only partly done and \d+ did not run/);
  assert.match(s, /Site audit \(2\)/);
});

test("HTML report is self-contained, escaped and complete", () => {
  const html = buildHtmlReport(record());
  assert.match(html, /^<!doctype html>/);
  assert.ok(!/<script/i.test(html), "no scripts and no unescaped markup");
  assert.ok(html.includes("API &lt;script&gt; returned 500"));
  assert.ok(html.includes("Bad &amp; broken"));
  assert.ok(html.includes('src="data:image/jpeg;base64,AAAA"'));
  for (const s of ["Executive summary", "Steps to reproduce", "Pages visited", "API endpoints exercised", "Findings by test mode", "Skipped for safety"]) assert.ok(html.includes(s), s);
  assert.ok(html.includes("qa@a.test"));
  assert.ok(!/<link|<script|src="http/.test(html), "no external resources");
});

test("HTML report has an index with working anchors and a findings index", () => {
  const html = buildHtmlReport(newRecord());
  assertAnchors(html);
  assert.ok(html.indexOf('id="index"') < html.indexOf('id="summary"'), "index comes first");
  for (const s of ["1. Executive summary", "2. Results at a glance", "3. The 16 checks", "4. Findings by category", "5. Appendices", "A. Button coverage", "B. Pages visited", "C. Endpoints", "D. How to read this report", "Findings index"]) assert.ok(html.includes(s), s);
  for (const id of ["summary", "glance", "checks", "findings", "appendices", "app-buttons", "app-pages", "app-endpoints", "app-reading", "cat-https-headers", "cat-favicon", "cat-buttons", "cat-vapt"]) {
    assert.ok(html.includes(`href="#${id}"`), `index links to #${id}`);
  }
  // Findings index: one row per finding, each linking to the card.
  for (let i = 1; i <= newFindings.length; i++) assert.ok(html.includes(`href="#f-${i}"`), `finding ${i} linked`);
  // Category order follows the groups: security (most severe first: vapt, then headers), functionality, site health.
  const pos = ["cat-vapt", "cat-https-headers", "cat-buttons", "cat-favicon"].map((id) => html.indexOf(`id="${id}"`));
  assert.deepEqual([...pos].sort((a, b) => a - b), pos);
});

test("the 16 checks table shows a text status for every check", () => {
  const html = buildHtmlReport(newRecord());
  const table = html.slice(html.indexOf('id="checks"'), html.indexOf('id="findings"'));
  assert.equal((table.match(/<tr class="st-/g) ?? []).length, 16);
  assert.ok(table.includes("✓ Passed") && table.includes("⚠ Issues found") && table.includes("– Not run"));
  assert.ok(table.includes("robots.txt found"), "notes are shown");
});

test("every finding shows what it means, impact, how to fix and references", () => {
  const html = buildHtmlReport(newRecord());
  const cards = html.split('<article class="finding"').slice(1);
  assert.equal(cards.length, newFindings.length);
  for (const c of cards) for (const label of ["What we found", "What this means", "Impact", "How to fix", "Steps to reproduce", "References"]) assert.ok(c.includes(`<h4>${label}</h4>`), label);
  // Remediation code spans and line breaks; escaping inside them.
  assert.ok(html.includes("<code>Strict-Transport-Security: max-age=31536000; includeSubDomains</code>"));
  assert.ok(html.includes("Marker nsp&lt;&quot;&#39;&gt; came back unescaped<br>on /search"));
  // References: only https links become links.
  assert.ok(html.includes('<a href="https://ok.test/ref">'));
  assert.ok(!html.includes('href="javascript:'));
  assert.ok(html.includes("<li>javascript:alert(1)</li>"));
  // Button coverage appendix, escaped.
  assert.ok(html.includes("&lt;b&gt;Delete&lt;/b&gt;"));
  assert.ok(html.includes("Nothing happened") && html.includes("Skipped for safety"));
  assert.ok(!/<script/i.test(html));
});

test("old records without checks or explanations still render fully", () => {
  const html = buildHtmlReport(record());
  assertAnchors(html);
  // Explanations come from the knowledge base at render time.
  assert.ok(html.includes(escapeHtml(KNOWLEDGE["img-no-alt"]!.impact)));
  assert.ok(html.includes(richText(KNOWLEDGE["server-error"]!.remediation)));
  assert.ok(html.includes("Accessibility") && html.includes("Stability and errors"));
  // Checks derived from the modes that ran: explore feeds broken-links and buttons, ui feeds responsive.
  const checks = checksOf(record());
  assert.equal(checks.length, 16);
  assert.equal(checks.find((c) => c.id === "buttons")!.status, "passed");
  assert.equal(checks.find((c) => c.id === "responsive")!.status, "passed");
  assert.equal(checks.find((c) => c.id === "vapt")!.status, "not-run");
  assert.ok(html.includes("Button-by-button results were not recorded"));
});

test("an empty run renders with valid anchors", () => {
  const html = buildHtmlReport(record([]));
  assertAnchors(html);
  assert.ok(html.includes("No findings."));
});

test("richText escapes first, then formats code and line breaks", () => {
  assert.equal(richText("a `<b>` c\nd"), "a <code>&lt;b&gt;</code> c<br>d");
  assert.equal(richText("odd ` tick"), "odd ` tick");
  assert.equal(richText(`<img src=x onerror="alert(1)">`), "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
});

test("reports hold no passwords, and text is escaped", () => {
  const rec = record();
  assert.equal((rec.config.accounts[0] as Record<string, unknown>).password, undefined);
  assert.ok(!buildHtmlReport(rec).includes("password\":"));
  assert.equal(escapeHtml(`<a href="x">'&'</a>`), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
});

test("the HTML report shows the run log as an escaped appendix, and omits it when absent", () => {
  const html = buildHtmlReport({ ...newRecord(), log: ["10:00 Security: <b>3</b> form(s) tested"] });
  assert.match(html, /id="app-log"/);
  assert.match(html, /&lt;b&gt;3&lt;\/b&gt; form\(s\) tested/);
  assert.doesNotMatch(buildHtmlReport(newRecord()), /id="app-log"/);
});

test("the HTML report shows partly-done checks as such, not as passed", () => {
  const checks = buildChecks([], ["vapt"], { vapt: "Ran out of time before the session management tests." }, ["vapt"]);
  const html = buildHtmlReport({ ...newRecord(), findings: [], checks });
  assert.match(html, /◐ Partly done/);
  assert.match(html, /1 partly done/);
});

test("every category belongs to exactly one report group", () => {
  const seen = CATEGORY_GROUPS.flatMap((g) => g.categories);
  assert.equal(new Set(seen).size, seen.length, "no category in two groups");
  for (const c of CATEGORY_ORDER) assert.ok(seen.includes(c), `${c} is in a group`);
});

test("findings are grouped (security first) and numbered in the same sequence as the index", () => {
  const { findings, groups } = orderedFindings(newRecord());
  assert.deepEqual(groups.map((g) => g.id), ["security", "functionality", "site-health"]);
  assert.deepEqual(findings.map((f) => f.id), ["n1", "n2", "n4", "n3"], "critical security first, then HSTS, then the button, then the favicon");
  // Within a group, the category with the most severe findings comes first.
  assert.deepEqual(groups[0]!.cats, ["vapt", "https-headers"]);
  const html = buildHtmlReport(newRecord());
  assertAnchors(html);
  for (const [no, label] of [["4.1", "Security"], ["4.1.1", "Security"], ["4.1.2", "HTTPS and security headers"], ["4.2", "Functionality and stability"], ["4.3", "Site health and compliance"]] as const) {
    assert.match(html, new RegExp(`<td class="no">${no.replace(/\./g, "\.")}</td><td><a href="#[^"]+">${label}`), `${no} ${label}`);
  }
  assert.match(html, /findings 1–2/, "the security group covers findings 1 and 2");
  const order = [...html.matchAll(/<h3>(\d+)\. /g)].map((m) => Number(m[1]));
  assert.deepEqual(order, [1, 2, 3, 4], "finding cards appear in numeric order");
  assert.match(buildHtmlReport({ ...newRecord(), log: ["a", "b"] }), /2 entries/);
});

test("downloads are named after the tested site and the run's date", () => {
  const at = (scope: string[], pages: string[] = []) =>
    reportFileName({ ...newRecord(), config: { ...newRecord().config, scope }, coverage: { ...newRecord().coverage, pages }, startedAt: new Date(2026, 10, 16, 9, 59).toISOString() });
  assert.equal(at(["https://www.Shop.Example.com/app"]), "shop.example.com-2026-11-16");
  assert.equal(at(["https://*.example.com"]), "example.com-2026-11-16");
  assert.equal(at(["http://localhost:3000"]), "localhost-3000-2026-11-16");
  assert.equal(at(["127.0.0.1:4517"]), "127.0.0.1-4517-2026-11-16");
  assert.equal(at([], ["https://docs.example.org/start"]), "docs.example.org-2026-11-16", "falls back to the first page visited");
  assert.equal(at(["not a url at all"]), "spidernetra-report-2026-11-16");
});
