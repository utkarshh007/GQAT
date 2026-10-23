import assert from "node:assert/strict";
import { test } from "node:test";
import { buildHtmlReport, buildJsonReport, buildStats, escapeHtml, localSummary } from "../../src/engine/report.ts";
import type { Finding, RunRecord } from "../../src/shared/types.ts";

const findings: Finding[] = [
  { id: "f1", mode: "explore", severity: "critical", kind: "server-error", title: "API <script> returned 500", detail: "Bad & broken", url: "https://a.test/x", at: "2026-01-01T00:00:00.000Z", steps: ["Open https://a.test/", 'Click the button "Go"'], screenshot: "data:image/jpeg;base64,AAAA" },
  { id: "f2", mode: "ui", severity: "minor", kind: "img-no-alt", title: "1 image(s) without alt text", detail: "d", url: "https://a.test/g", at: "2026-01-01T00:00:01.000Z", steps: ["Open", "Observe"] },
];

const record = (): RunRecord => {
  const stats = buildStats(findings, { actions: 10, pages: 3, endpoints: 2, durationSeconds: 125.4 });
  return {
    id: "run-1",
    tool: "Netras Spider",
    version: "1.0.0",
    startedAt: "2026-01-01T00:00:00.000Z",
    endedAt: "2026-01-01T00:02:05.000Z",
    config: { scope: ["https://a.test"], modes: ["explore", "ui"], minutes: 2, safety: "safe", seed: 1, accounts: [{ role: "admin", loginUrl: "https://a.test/login", username: "qa@a.test" }] },
    brain: "local",
    summary: localSummary(findings, stats, ["https://a.test"]),
    stats,
    coverage: { pages: ["https://a.test/"], endpoints: ["GET https://a.test/api"], externalLinks: ["https://x.test/"], skippedRisky: ['button "Delete" on /'] },
    findings,
    stoppedBy: "time",
  };
};

test("stats count by severity and mode", () => {
  const s = buildStats(findings, { actions: 1, pages: 1, endpoints: 0, durationSeconds: 1.6 });
  assert.equal(s.bySeverity.critical, 1);
  assert.equal(s.bySeverity.major, 0);
  assert.equal(s.byMode.ui, 1);
  assert.equal(s.byMode.api, 0);
  assert.equal(s.durationSeconds, 2);
});

test("local summary mentions counts and the worst issue", () => {
  const r = record();
  assert.match(r.summary, /2 distinct issues/);
  assert.match(r.summary, /1 critical issue needs attention/);
  assert.match(r.summary, /API <script> returned 500/);
  assert.match(localSummary([], r.stats, ["https://a.test"]), /No defects were found/);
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

test("JSON export round-trips and holds no passwords", () => {
  const j = JSON.parse(buildJsonReport(record()));
  assert.equal(j.findings.length, 2);
  assert.equal(j.config.accounts[0].password, undefined);
  assert.equal(escapeHtml(`<a href="x">'&'</a>`), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
});
