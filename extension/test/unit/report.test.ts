import assert from "node:assert/strict";
import { test } from "node:test";
import { buildChecks, CATEGORY_GROUPS, CATEGORY_ORDER, enrichFinding, KNOWLEDGE } from "../../src/engine/knowledge.ts";
import { buildHtmlReport, buildStats, checksOf, clientName, escapeHtml, findingCodes, localSummary, modeName, orderedFindings, readinessScore, reportFileName, reportReference, richText, standardsOf } from "../../src/engine/report.ts";
import { cvssBaseScore, TYPICAL_VECTORS, typicalCvss } from "../../src/engine/cvss.ts";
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
  for (const s of ["Executive Summary", "Steps to reproduce", "Pages visited", "API endpoints exercised", "Multi-Modal Test Execution Summary", "Skipped for safety", "Document Control"]) assert.ok(html.includes(s), s);
  assert.ok(html.includes("qa@a.test"));
  assert.ok(!/<link|<script|src="http/.test(html), "no external resources");
});

test("the report follows the Netras template: cover, document control, sections 01-10, appendices", () => {
  const html = buildHtmlReport(newRecord());
  assertAnchors(html);
  assert.match(html, /<p class="word">NETRAS<\/p>/);
  assert.ok(html.includes("Autonomous Quality Assurance, Resilience &amp; Security Intelligence"));
  for (const s of ["Prepared For", "Prepared By", "Report Reference ID", "Assessment Window", "Delivery Date", "Document Version", "STRICTLY CONFIDENTIAL — CLIENT &amp; ASSUREX EYES ONLY"]) assert.ok(html.includes(s), s);
  assert.ok(html.includes('<span class="chip">NTR-2026-0101-AT</span>'), "reference ID from the date and the client's initials");
  const titles = ["Executive Summary", "Exploratory QA", "Functional Testing", "UI/UX &amp; Cross-Viewport Audit", "Monkey Testing (Seeded Chaos)", "Component + API Fuzzing", "Site Audit", "Security Assessment", "Prioritized Remediation Roadmap", "Formal Attestation &amp; Sign-Off"];
  const pos = titles.map((t, i) => html.indexOf(`<h2><span class="n">${String(i + 1).padStart(2, "0")}</span> ${t}</h2>`));
  assert.ok(pos.every((p) => p > 0), "every numbered section is present");
  assert.deepEqual([...pos].sort((a, b) => a - b), pos, "in order");
  assert.ok(html.indexOf('id="control"') < html.indexOf('id="sec-01"'), "document control and contents come first");
  for (const id of ["sec-01", "sec-02", "sec-07", "sec-08", "sec-09", "sec-10", "app-checks", "app-details", "app-buttons", "app-pages", "app-reading"]) assert.ok(html.includes(`href="#${id}"`), `contents link to #${id}`);
  assert.match(html, /Overall Release Readiness Score: <b>\d+<\/b> \/ 100/);
  // Unselected modes say so; selected ones have a Scope line.
  const fnc = html.slice(html.indexOf('id="sec-03"'), html.indexOf('id="sec-04"'));
  assert.ok(fnc.includes("Not selected for this assessment."));
  assert.match(html.slice(html.indexOf('id="sec-02"'), html.indexOf('id="sec-03"')), /<b>Scope:<\/b>/);
});

test("findings get section IDs: security categories go to section 08 whichever mode found them", () => {
  const html = buildHtmlReport(newRecord());
  const { code } = findingCodes(newRecord());
  const ids = Object.fromEntries([...code].map(([f, c]) => [f.id, c]));
  assert.deepEqual(ids, { n1: "SEC-001", n2: "SEC-002", n3: "AUD-01", n4: "EXP-01" }, "critical XSS first, HSTS (found by the audit) second");
  const sec = html.slice(html.indexOf('id="sec-08"'), html.indexOf('id="sec-09"'));
  for (const label of ["Severity &amp; CVSS v3.1", "Standards Mapping", "Affected Endpoint", "Remediation Status", "Business Impact", "Proof of Concept", "Recommended Remediation"]) assert.ok(sec.includes(label), label);
  assert.ok(sec.includes("<h3>SEC-001 — Query parameter q is reflected as markup</h3>"));
  assert.ok(sec.includes("<b>6.1</b> (Medium) <code>CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N</code>"), "typical CVSS of reflected XSS");
  assert.match(sec, /CWE-79/);
  assert.match(sec, /<pre class="poc"># SEC-001 · reflected-xss\nTarget: {3}https:\/\/a\.test\/search\?q=x/);
  // The mode tables: ID | Observation & Affected Route | Severity | Recommended Fix, with the template's grades.
  const exp = html.slice(html.indexOf('id="sec-02"'), html.indexOf('id="sec-03"'));
  assert.ok(exp.includes("<th>Observation &amp; Affected Route</th>") && exp.includes('href="#EXP-01"') && exp.includes("<code>/settings</code>"));
  assert.ok(exp.includes('<span class="grade g-major">HIGH</span>'));
  // The executive table's statuses: explore has a major finding, security a critical one, functional did not run.
  const exec = html.slice(html.indexOf("Multi-Modal Test Execution Summary"), html.indexOf('id="sec-02"'));
  assert.match(exec, /Exploratory QA.*?HIGH RISK/s);
  assert.match(exec, /Functional Testing.*?NOT RUN/s);
  assert.match(exec, /Security Assessment.*?CRITICAL/s);
  // Roadmap: phase 1 holds the critical finding.
  const road = html.slice(html.indexOf('id="sec-09"'), html.indexOf('id="sec-10"'));
  assert.match(road, /Phase 1.*?Days 1–2.*?href="#SEC-001"/s);
  assert.match(road, /Phase 3.*?href="#AUD-01"/s);
});

test("the site audit groups the checks into the template's four categories", () => {
  const html = buildHtmlReport(newRecord());
  const audit = html.slice(html.indexOf('id="sec-07"'), html.indexOf('id="sec-08"'));
  for (const g of ["Headers &amp; Crawlers", "Brand &amp; Metadata", "Policies &amp; Consent", "Navigation &amp; Browsers"]) assert.ok(audit.includes(`<b>${g}</b>`), g);
  assert.match(audit, /Headers &amp; Crawlers.*?ISSUES.*?href="#SEC-002"/s, "the HSTS finding is listed as the action, linked to its security card");
  assert.match(audit, /Policies &amp; Consent.*?NOT RUN/s);
});

test("the 16 checks table shows a text status for every check", () => {
  const html = buildHtmlReport(newRecord());
  const table = html.slice(html.indexOf('id="app-checks"'), html.indexOf('id="app-details"'));
  assert.equal((table.match(/<tr class="st-/g) ?? []).length, 16);
  assert.ok(table.includes("✓ Passed") && table.includes("⚠ Issues found") && table.includes("– Not run"));
  assert.ok(table.includes("robots.txt found"), "notes are shown");
});

test("every finding shows what it means, impact, how to fix and references", () => {
  const html = buildHtmlReport(newRecord());
  // Non-security findings: a detail card in appendix B.
  const cards = html.split('<article class="finding').slice(1);
  assert.equal(cards.length, 2);
  for (const c of cards) for (const label of ["What we found", "What this means", "Impact", "How to fix", "Steps to reproduce"]) assert.ok(c.includes(`<h4>${label}</h4>`), label);
  // Security findings: the section 08 card.
  const secs = html.split('<article class="sec"').slice(1);
  assert.equal(secs.length, 2);
  for (const c of secs) for (const label of ["Observation", "Business Impact", "Recommended Remediation", "References"]) assert.ok(c.includes(`<h4>${label}</h4>`), label);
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

test("the readiness score falls with severity, never lets minor issues outweigh a critical one, and bands the result", () => {
  const z = { critical: 0, major: 0, minor: 0, info: 0 };
  assert.deepEqual(readinessScore(z), { score: 100, band: "Pass", verdict: "Release ready" });
  assert.ok(readinessScore({ ...z, minor: 200 }).score > readinessScore({ ...z, critical: 2 }).score, "200 minor issues still score better than 2 critical");
  assert.ok(readinessScore({ ...z, major: 3 }).score < readinessScore({ ...z, major: 2 }).score);
  assert.equal(readinessScore({ ...z, critical: 1 }).band, "Conditional Pass", "one critical blocks a Pass");
  assert.equal(readinessScore({ critical: 1000, major: 1000, minor: 1000, info: 1000 }).score, 15, "the floor is 100 minus every cap");
  assert.equal(readinessScore({ critical: 1000, major: 1000, minor: 1000, info: 1000 }).band, "Fail");
});

test("CVSS v3.1 base scores match the specification's reference values", () => {
  assert.equal(cvssBaseScore("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.equal(cvssBaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
  assert.equal(cvssBaseScore("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 8.8);
  assert.equal(cvssBaseScore("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"), 7.4);
  assert.equal(cvssBaseScore("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0);
  assert.equal(cvssBaseScore("AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), null);
  assert.equal(typicalCvss("sql-injection")!.rating, "Critical");
  assert.equal(typicalCvss("missing-permissions-policy"), null, "informational items are not scored");
  for (const [kind, v] of Object.entries(TYPICAL_VECTORS)) {
    assert.ok(KNOWLEDGE[kind], `${kind} is a known finding kind`);
    assert.ok(cvssBaseScore(v) !== null, `${kind} has a valid vector`);
  }
});

test("standards come from the references, else from the category's OWASP entry", () => {
  const xss = enrichFinding({ ...newFindings[0]!, references: undefined, category: undefined });
  assert.ok(standardsOf(xss).includes("CWE-79"));
  assert.deepEqual(standardsOf({ ...xss, references: [] }), ["OWASP A03:2021 – Injection"]);
  assert.deepEqual(standardsOf({ ...xss, references: ["https://owasp.org/Top10/A01_2021-Broken_Access_Control/", "https://cwe.mitre.org/data/definitions/639.html"] }), ["CWE-639", "OWASP A01:2021 – Broken Access Control"]);
});

test("the report is prepared for the name given at the start, else the site", () => {
  assert.equal(clientName(newRecord()), "a.test");
  const named = { ...newRecord(), config: { ...newRecord().config, preparedFor: "Mega Foods Ltd" } };
  assert.equal(clientName(named), "Mega Foods Ltd");
  assert.equal(reportReference(named), "NTR-2026-0101-MF");
  assert.ok(buildHtmlReport(named).includes("<p class=\"client\">Mega Foods Ltd</p>"));
});

test("per-mode activity appears in the executive table and the section's scope", () => {
  const html = buildHtmlReport({ ...newRecord(), modeActivity: { explore: { actions: 42, pages: 7, seconds: 125 } } });
  assert.match(html, /42 actions · 7 pages/);
  assert.match(html, /Netras spent 2 minutes in this mode, took 42 actions and visited 7 pages\./);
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
  assert.match(html, /Ran out of time before the session management tests\./);
});

test("every category belongs to exactly one report group", () => {
  const seen = CATEGORY_GROUPS.flatMap((g) => g.categories);
  assert.equal(new Set(seen).size, seen.length, "no category in two groups");
  for (const c of CATEGORY_ORDER) assert.ok(seen.includes(c), `${c} is in a group`);
});

test("findings are ordered security first, most severe first", () => {
  const { findings, groups } = orderedFindings(newRecord());
  assert.deepEqual(groups.map((g) => g.id), ["security", "functionality", "site-health"]);
  assert.deepEqual(findings.map((f) => f.id), ["n1", "n2", "n4", "n3"], "critical security first, then HSTS, then the button, then the favicon");
  assert.deepEqual(groups[0]!.cats, ["vapt", "https-headers"]);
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
