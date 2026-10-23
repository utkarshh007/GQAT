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
