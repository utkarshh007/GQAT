import assert from "node:assert/strict";
import { test } from "node:test";
import { FindingStore, findingKey, normaliseMessage } from "../../src/engine/dedupe.ts";
import type { Finding } from "../../src/shared/types.ts";

let n = 0;
const fnd = (p: Partial<Finding>): Finding => ({ id: "f" + ++n, mode: "explore", severity: "minor", kind: "dead-link", title: "Broken link", detail: "d", url: "https://a.test/x", at: new Date(Date.UTC(2026, 0, 1, 0, 0, n)).toISOString(), steps: ["Open", "Click", "Observe"], ...p });

test("messages normalise numbers, positions and ids", () => {
  assert.equal(normaliseMessage("Error at app.js:10:22 for order 123"), normaliseMessage("Error at app.js:99:1 for order 456"));
});

test("same kind/page/message is one finding; shortest steps and worst severity win", () => {
  const s = new FindingStore();
  assert.equal(s.add(fnd({ steps: ["a", "b", "c", "d"] })).added, true);
  const r = s.add(fnd({ steps: ["a", "b"], severity: "major" }));
  assert.equal(r.added, false);
  assert.equal(s.list.length, 1);
  assert.deepEqual(s.list[0]!.steps, ["a", "b"]);
  assert.equal(s.list[0]!.severity, "major");
  assert.match(s.final()[0]!.detail, /seen 2 times/);
});

test("exceptions de-duplicate across pages; page findings do not", () => {
  const a = fnd({ kind: "js-exception", title: "Uncaught exception: TypeError x", url: "https://a.test/1" });
  const b = fnd({ kind: "js-exception", title: "Uncaught exception: TypeError x", url: "https://a.test/2" });
  assert.equal(findingKey(a), findingKey(b));
  const c = fnd({ kind: "img-no-alt", title: "1 image", url: "https://a.test/home" });
  const d = fnd({ kind: "img-no-alt", title: "1 image", url: "https://a.test/about" });
  assert.notEqual(findingKey(c), findingKey(d));
  assert.equal(findingKey(fnd({ url: "https://a.test/orders/1" })), findingKey(fnd({ url: "https://a.test/orders/2" })));
});

test("final() sorts by severity", () => {
  const s = new FindingStore();
  s.add(fnd({ kind: "a", severity: "info" }));
  s.add(fnd({ kind: "b", severity: "critical" }));
  s.add(fnd({ kind: "c", severity: "minor" }));
  assert.deepEqual(
    s.final().map((f) => f.severity),
    ["critical", "minor", "info"],
  );
});

test("one template defect on many pages is one finding, listing the pages", () => {
  const s = new FindingStore();
  let n = 0;
  const add = (kind: string, severity: Finding["severity"], title: string, url: string) =>
    s.add({ id: "f" + ++n, mode: "ui", severity, kind, title, detail: "d", url, at: `2026-12-08T10:${String(n).padStart(2, "0")}:00Z`, steps: [] });
  const pages = ["/", "/a", "/b/c", "/b/d"];
  const U = (p: string) => "https://site.test" + p;
  for (const p of pages) {
    add("img-no-alt", "minor", `4 image(s) without alt text: ${p}`, U(p));
    add("low-contrast", "minor", `Text with low colour contrast: ${p}`, U(p));
    add("broken-resource", "minor", "Broken image: /build/tab-bg.svg returns 404", U(p));
  }
  // Must stay separate: a different shared file, and kinds whose identity IS the page.
  add("broken-resource", "minor", "Broken script: /js/legacy.js returns 404", U("/"));
  add("dead-link", "major", "Broken link: /old returns 404", U("/old"));
  add("dead-link", "major", "Broken link: /gone returns 404", U("/gone"));

  const out = s.final();
  const titles = out.map((f) => f.title);
  assert.equal(out.length, 6, `12 raw findings roll up to 6: ${titles.join(" | ")}`);
  assert.ok(titles.includes("4 image(s) without alt text — on 4 pages"));
  assert.ok(titles.includes("Text with low colour contrast — on 4 pages"));
  assert.ok(titles.includes("Broken image: /build/tab-bg.svg returns 404 — on 4 pages"));
  // The root page is in the roll-up, not left out on its own.
  const alt = out.find((f) => f.kind === "img-no-alt")!;
  assert.match(alt.detail, /Pages affected:/);
  assert.ok(alt.detail.includes("https://site.test/\n"), "the root page is listed");
  assert.ok(alt.detail.includes("https://site.test/b/c"), "a deep page is listed");
  // Never merged.
  assert.ok(titles.includes("Broken script: /js/legacy.js returns 404"), "a different shared file stays its own finding");
  assert.equal(titles.filter((t) => t.startsWith("Broken link")).length, 2, "each dead link stays its own finding");
  // A defect on a single page keeps its original title.
  const s2 = new FindingStore();
  s2.add({ id: "x", mode: "ui", severity: "minor", kind: "low-contrast", title: "Text with low colour contrast: /only", detail: "d", url: "https://site.test/only", at: "2026-12-08T10:00:00Z", steps: [] });
  assert.equal(s2.final()[0]!.title, "Text with low colour contrast: /only");
});
