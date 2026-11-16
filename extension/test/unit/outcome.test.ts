import assert from "node:assert/strict";
import { test } from "node:test";
import { classifyOutcome, errorScreen, leaksStackTrace, newText } from "../../src/engine/outcome.ts";

const base = { beforeText: "Newsletter\nSubscribe", afterText: "Newsletter\nSubscribe", visibleErrors: [] as string[], nativeInvalid: false, statuses: [] as number[], exceptions: 0, urlChanged: false };

test("new text is what appeared after the action", () => {
  assert.equal(newText("a\nb", "a\nb\nc"), "c");
});

test("outcomes: crashed, refused, accepted, unclear", () => {
  assert.equal(classifyOutcome({ ...base, exceptions: 1 }).outcome, "crashed");
  assert.equal(classifyOutcome({ ...base, statuses: [500] }).outcome, "crashed");
  assert.equal(classifyOutcome({ ...base, nativeInvalid: true }).outcome, "refused");
  assert.equal(classifyOutcome({ ...base, visibleErrors: ["Name is required"] }).outcome, "refused");
  assert.equal(classifyOutcome({ ...base, afterText: base.beforeText + "\nPlease enter a valid email." }).outcome, "refused");
  assert.equal(classifyOutcome({ ...base, statuses: [400] }).outcome, "refused");
  assert.equal(classifyOutcome({ ...base, statuses: [200], afterText: base.beforeText + "\nThanks, you're subscribed!" }).outcome, "accepted");
  assert.equal(classifyOutcome({ ...base, statuses: [201] }).outcome, "accepted");
  assert.equal(classifyOutcome(base).outcome, "unclear");
});

test("error screens are recognised, ordinary words are not", () => {
  assert.ok(errorScreen("Oops\n500 Internal Server Error"));
  assert.ok(errorScreen("Something went wrong. Try again."));
  assert.ok(errorScreen("Total: NaN"));
  assert.ok(errorScreen("Price: [object Object]"));
  assert.equal(errorScreen("Welcome to Acme Shop\nOur products"), null);
  assert.equal(errorScreen("The variable may be undefined behaviour in C"), null);
});

test("stack traces and internals in responses are detected", () => {
  assert.ok(leaksStackTrace("Error: boom\n    at search (/srv/app/routes/search.js:21:9)"));
  assert.ok(leaksStackTrace("You have an error in your SQL syntax near"));
  assert.ok(leaksStackTrace("Traceback (most recent call last):\n  File"));
  assert.equal(leaksStackTrace('{"error":"Please enter your name."}'), null);
});

test("error-styled text is a refusal only when it is new and reads like an error", () => {
  // A red "1 critical" badge is styling, not a message about the input.
  assert.notEqual(classifyOutcome({ ...base, visibleErrors: ["· 1 critical"] }).outcome, "refused");
  // An error that was on the page before submitting is not a reaction to it.
  assert.notEqual(classifyOutcome({ ...base, visibleErrors: ["Payment failed last month"], beforeErrors: ["Payment failed last month"] }).outcome, "refused");
  assert.equal(classifyOutcome({ ...base, visibleErrors: ["Email is invalid"], beforeErrors: [] }).outcome, "refused");
});

test("409 (already exists) is not a refusal of valid data", () => {
  assert.equal(classifyOutcome({ ...base, statuses: [409] }).outcome, "unclear");
  assert.equal(classifyOutcome({ ...base, statuses: [409, 422] }).outcome, "refused");
});
