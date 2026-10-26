import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { buildChecks, CATEGORY_DESCRIPTIONS, CATEGORY_NAMES, CATEGORY_ORDER, categoryOf, enrichFinding, guessCategory, KNOWLEDGE, knowledgeFor } from "../../src/engine/knowledge.ts";
import type { Category, CheckId, Finding } from "../../src/shared/types.ts";
import { CHECKS } from "../../src/shared/types.ts";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..", "..");
const engineDir = join(here, "..", "..", "src", "engine");

/** The catalogue table in ARCHITECTURE.md ("Finding kinds"): category -> kinds. */
function catalogue(): Map<string, Category> {
  const md = readFileSync(join(root, "ARCHITECTURE.md"), "utf8");
  const start = md.indexOf("### Finding kinds");
  assert.ok(start >= 0, "ARCHITECTURE.md has a 'Finding kinds' section");
  const section = md.slice(start).split(/\n#{2,3} /)[0]!;
  const out = new Map<string, Category>();
  for (const line of section.split("\n")) {
    const m = /^\|\s*`([a-z-]+)`\s*\|(.*)\|\s*$/.exec(line);
    if (!m) continue;
    for (const kind of m[2]!.matchAll(/`([a-z0-9-]+)`/g)) out.set(kind[1]!, m[1] as Category);
  }
  return out;
}

/** Every finding kind written as a string literal (`kind: "…"`, including ternaries) in the engine's source. */
const ACTION_KINDS = new Set(["click", "type", "select", "navigate", "key", "back", "reload", "resize", "submit", "done"]);
function sourceKinds(): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (name.endsWith(".ts")) {
        const src = readFileSync(p, "utf8");
        for (const m of src.matchAll(/\bkind:\s*([^,}\n]+)/g)) {
          // A finding (or a finding-like issue) carries a severity next to its kind; actions, payload kinds and
          // element kinds do not.
          const near = src.slice(Math.max(0, m.index - 300), m.index + 300);
          if (!/\bseverity\b/.test(near)) continue;
          for (const lit of m[1]!.matchAll(/"([a-z0-9-]+)"/g)) {
            if (!ACTION_KINDS.has(lit[1]!)) out.set(lit[1]!, p);
          }
        }
      }
    }
  };
  walk(engineDir);
  return out;
}

const finding = (over: Partial<Finding> = {}): Finding => ({ id: "f1", mode: "audit", severity: "major", kind: "missing-hsts", title: "t", detail: "d", url: "https://a.test/", at: "2026-01-01T00:00:00.000Z", steps: ["Open"], ...over });

test("(a) every kind in the ARCHITECTURE.md catalogue has a knowledge-base entry", () => {
  const cat = catalogue();
  assert.ok(cat.size >= 90, `catalogue parsed (${cat.size} kinds)`);
  const missing = [...cat.keys()].filter((kind) => !Object.hasOwn(KNOWLEDGE, kind));
  assert.deepEqual(missing, [], `missing entries: ${missing.join(", ")}`);
});

test("(b) every finding kind emitted by the engine source has an entry", () => {
  const kinds = sourceKinds();
  assert.ok(kinds.size > 10, `found ${kinds.size} kinds in the source`);
  const missing = [...kinds].filter(([kind]) => !Object.hasOwn(KNOWLEDGE, kind)).map(([kind, file]) => `${kind} (${file})`);
  assert.deepEqual(missing, [], `kinds without a knowledge entry: ${missing.join(", ")}`);
});

test("(c) every entry is complete, short enough and references https URLs", () => {
  for (const [kind, k] of Object.entries(KNOWLEDGE)) {
    for (const field of ["explanation", "impact", "remediation"] as const) {
      assert.ok(k[field].trim().length >= 20, `${kind}.${field} is filled in`);
    }
    assert.ok(k.explanation.length <= 400, `${kind}.explanation is short (${k.explanation.length} chars)`);
    assert.ok(k.impact.length <= 400, `${kind}.impact is short (${k.impact.length} chars)`);
    assert.ok(k.remediation.length <= 700, `${kind}.remediation is short (${k.remediation.length} chars)`);
    assert.ok(k.references.length >= 1 && k.references.length <= 3, `${kind} has 1-3 references`);
    for (const r of k.references) assert.match(r, /^https:\/\/[a-z0-9.-]+\.[a-z]{2,}\/\S*$/, `${kind} reference ${r}`);
    assert.ok(CATEGORY_ORDER.includes(k.category), `${kind} has a known category`);
    assert.equal((k.remediation.match(/`/g) ?? []).length % 2, 0, `${kind}.remediation has balanced backticks`);
  }
  for (const c of CATEGORY_ORDER) {
    assert.ok(CATEGORY_NAMES[c], `name for ${c}`);
    assert.ok(CATEGORY_DESCRIPTIONS[c].length > 20, `description for ${c}`);
  }
  assert.equal(new Set(CATEGORY_ORDER).size, CATEGORY_ORDER.length);
});

test("(d) each kind's category matches the catalogue", () => {
  for (const [kind, category] of catalogue()) assert.equal(KNOWLEDGE[kind]?.category, category, kind);
});

test("buildChecks: 16 checks in order, issues / passed / not-run, counts and notes", () => {
  const findings = [
    finding({ id: "a", kind: "missing-hsts", category: "https-headers" }),
    finding({ id: "b", kind: "missing-csp" }), // no category yet: taken from the knowledge base
    finding({ id: "c", kind: "reflected-xss", mode: "security" }),
    finding({ id: "d", kind: "js-exception", mode: "explore" }), // stability: not one of the 16
  ];
  const checks = buildChecks(findings, ["https-headers", "favicon", "vapt"] as CheckId[], { favicon: "favicon.ico served", robots: "robots.txt not reachable" });
  assert.deepEqual(checks.map((c) => c.id), CHECKS.map((c) => c.id));
  assert.equal(checks.length, 16);
  const by = Object.fromEntries(checks.map((c) => [c.id, c]));
  assert.deepEqual(by["https-headers"], { id: "https-headers", name: CHECKS[0]!.name, status: "issues", findings: 2 });
  assert.equal(by.vapt!.status, "issues");
  assert.equal(by.vapt!.findings, 1);
  assert.equal(by.favicon!.status, "passed");
  assert.equal(by.favicon!.note, "favicon.ico served");
  assert.equal(by.robots!.status, "not-run");
  assert.equal(by.robots!.note, "robots.txt not reachable");
  assert.equal(by.logo!.status, "not-run");
  assert.equal(by.logo!.findings, 0);
  assert.ok(!("note" in by.logo!));
  // A check with findings is "issues" even if it was not listed as run.
  assert.equal(buildChecks([finding({ kind: "dead-link" })], [])[4]!.status, "issues");
});

test("enrichFinding fills from the knowledge base and keeps values already set", () => {
  const f = enrichFinding(finding({ kind: "missing-hsts" }));
  assert.equal(f.category, "https-headers");
  assert.equal(f.explanation, KNOWLEDGE["missing-hsts"]!.explanation);
  assert.equal(f.impact, KNOWLEDGE["missing-hsts"]!.impact);
  assert.equal(f.remediation, KNOWLEDGE["missing-hsts"]!.remediation);
  assert.deepEqual(f.references, KNOWLEDGE["missing-hsts"]!.references);
  assert.equal(f.title, "t");

  const kept = enrichFinding(finding({ kind: "missing-hsts", category: "vapt", explanation: "mine", impact: "my impact", remediation: "my fix", references: ["https://example.com/x"] }));
  assert.equal(kept.category, "vapt");
  assert.equal(kept.explanation, "mine");
  assert.equal(kept.impact, "my impact");
  assert.equal(kept.remediation, "my fix");
  assert.deepEqual(kept.references, ["https://example.com/x"]);

  // Empty strings are treated as unset.
  assert.equal(enrichFinding(finding({ explanation: "" })).explanation, KNOWLEDGE["missing-hsts"]!.explanation);
});

test("unknown kinds get a sensible category and non-empty generic text", () => {
  for (const [kind, mode, expected] of [
    ["something-odd", "security", "vapt"],
    ["something-odd", "functional", "input-validation"],
    ["something-odd", "ui", "layout"],
    ["something-odd", "api", "api"],
    ["something-odd", "explore", "stability"],
    ["stored-xss", "explore", "vapt"],
    ["missing-x-header-thing", "audit", "general-headers"],
  ] as const) {
    const f = enrichFinding(finding({ kind, mode }));
    assert.equal(f.category, expected, `${kind} in ${mode}`);
    assert.ok(f.explanation!.length > 20 && f.impact!.length > 20 && f.remediation!.length > 20, "generic text is filled");
    assert.ok(f.references!.length >= 1);
    for (const r of f.references!) assert.match(r, /^https:\/\//);
  }
  assert.equal(guessCategory("totally-unknown"), "stability");
  assert.equal(knowledgeFor("toString").category, guessCategory("toString"), "prototype keys are not entries");
  assert.equal(categoryOf({ kind: "dead-link", mode: "explore" }), "broken-links");
  assert.equal(categoryOf({ kind: "dead-link", mode: "explore", category: "buttons" }), "buttons");
});

test("buildChecks: a check that ran only in part is 'partial', never 'passed'; findings still win", () => {
  const checks = buildChecks([], ["vapt", "favicon"] as CheckId[], { vapt: "Not completed in the time budget: CORS." }, ["vapt"] as CheckId[]);
  const vapt = checks.find((c) => c.id === "vapt")!;
  assert.equal(vapt.status, "partial");
  assert.equal(vapt.note, "Not completed in the time budget: CORS.");
  assert.equal(checks.find((c) => c.id === "favicon")!.status, "passed");
  assert.equal(buildChecks([finding({ kind: "dead-link" })], ["broken-links"] as CheckId[], {}, ["broken-links"] as CheckId[])[4]!.status, "issues");
});
