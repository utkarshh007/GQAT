import assert from "node:assert/strict";
import { test } from "node:test";
import { GARBAGE, fieldKind, invalidVariants, LONG_TEXT_LENGTH, rng, validValue } from "../../src/engine/inputs.ts";
import { planAttempts } from "../../src/engine/modes/functional.ts";
import { nextMove } from "../../src/engine/modes/monkey.ts";

const f = (type: string, label = "", name = "", extra = {}) => ({ type, label, name, placeholder: "", autocomplete: "", required: false, min: "", max: "", maxLength: -1, pattern: "", id: "x", options: [] as string[], ...extra });

test("the PRNG is deterministic per seed", () => {
  const a = rng(42);
  const b = rng(42);
  const c = rng(43);
  const sa = Array.from({ length: 5 }, a);
  const sb = Array.from({ length: 5 }, b);
  const sc = Array.from({ length: 5 }, c);
  assert.deepEqual(sa, sb);
  assert.notDeepEqual(sa, sc);
  assert.ok(sa.every((x) => x >= 0 && x < 1));
});

test("monkey moves repeat for the same seed", () => {
  const r1 = rng(7);
  const r2 = rng(7);
  const m1 = Array.from({ length: 30 }, () => nextMove(r1));
  const m2 = Array.from({ length: 30 }, () => nextMove(r2));
  assert.deepEqual(m1, m2);
  assert.ok(new Set(m1).size > 3);
});

test("field kinds come from type, then label/name words", () => {
  assert.equal(fieldKind(f("email")), "email");
  assert.equal(fieldKind(f("text", "Email address")), "email");
  assert.equal(fieldKind(f("text", "", "phone")), "tel");
  assert.equal(fieldKind(f("text", "Your name")), "name");
  assert.equal(fieldKind(f("search")), "search");
  assert.equal(fieldKind(f("text", "Quantity")), "number");
  assert.equal(fieldKind(f("password")), "password");
  assert.equal(fieldKind(f("text", "Company")), "text");
});

test("valid values respect bounds", () => {
  assert.match(validValue("email"), /^[^@\s]+@[^@\s]+\.[a-z]+$/);
  assert.equal(validValue("number", { min: "10", max: "20" }), "15");
  assert.equal(validValue("number", { min: "5", max: "" }), "6");
  assert.equal(validValue("text", { maxLength: 4 }), "Test");
  assert.equal(validValue("select", { options: ["", "a", "b"] }), "a");
});

test("invalid variants: required → empty, email → malformed, long text, special characters", () => {
  const v = invalidVariants("email", f("email", "Email", "email", { required: true }));
  assert.equal(v[0]!.name, "empty required field");
  assert.ok(v.some((x) => x.name === "invalid email" && x.expect === "refuse"));
  assert.ok(v.some((x) => x.value.length === LONG_TEXT_LENGTH && x.expect === "survive"));
  assert.ok(v.some((x) => x.value.includes("'")));
  const n = invalidVariants("number", f("number", "Age", "age", { min: "0" }));
  assert.ok(n.some((x) => x.name === "negative number" && x.expect === "refuse"));
  assert.deepEqual(invalidVariants("select", f("select")), []);
  assert.ok(GARBAGE.some((g) => g.length >= 20000));
});

test("form attempts: valid first, then round-robin across fields, never passwords", () => {
  const plan = planAttempts({ fields: [f("text", "Name", "name", { required: true }), f("email", "Email", "email"), f("password", "Password", "pw")] }, 6);
  assert.equal(plan.length, 6);
  assert.equal(plan[0]!.variant, undefined);
  assert.equal(plan[1]!.field!.name, "name");
  assert.equal(plan[2]!.field!.name, "email");
  assert.ok(plan.every((a) => a.field?.type !== "password"));
});
