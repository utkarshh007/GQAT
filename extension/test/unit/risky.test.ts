import assert from "node:assert/strict";
import { test } from "node:test";
import { canReplay, canSubmitForm, isRisky, riskCategories } from "../../src/engine/risky.ts";

const btn = (text: string, extra: Record<string, unknown> = {}) => ({ tag: "button", text, ...extra });

test("destructive, payment, sending, sign-out and security controls are detected by text", () => {
  assert.deepEqual(riskCategories(btn("Delete account")), ["delete"]);
  assert.ok(riskCategories(btn("Remove item")).includes("delete"));
  assert.ok(riskCategories(btn("Pay now")).includes("payment"));
  assert.ok(riskCategories(btn("Proceed to checkout")).includes("payment"));
  assert.ok(riskCategories(btn("Place order")).includes("order"));
  assert.ok(riskCategories(btn("Send invitation")).includes("send"));
  assert.ok(riskCategories(btn("Sign out")).includes("signout"));
  assert.ok(riskCategories(btn("Log out")).includes("signout"));
  assert.ok(riskCategories(btn("Change password")).includes("security"));
  assert.ok(riskCategories(btn("Enable two-factor")).includes("security"));
  assert.deepEqual(riskCategories(btn("Show details")), []);
  assert.deepEqual(riskCategories(btn("Refresh stats")), []);
  assert.deepEqual(riskCategories(btn("Next page")), []);
});

test("aria-label, title, name and href count; context makes a generic OK risky", () => {
  assert.ok(riskCategories(btn("", { ariaLabel: "Delete row" })).includes("delete"));
  assert.ok(riskCategories(btn("x", { title: "Remove" })).includes("delete"));
  assert.ok(riskCategories({ tag: "a", text: "Bye", href: "https://a.test/logout" }).includes("signout"));
  assert.ok(riskCategories(btn("OK", { context: "Are you sure you want to delete this project?" })).includes("delete"));
  assert.ok(riskCategories(btn("Confirm", { context: "Payment details: pay $20" })).includes("payment"));
  assert.deepEqual(riskCategories(btn("OK", { context: "Your settings were saved" })), []);
});

test("form submission is risky only for non-GET forms", () => {
  assert.ok(riskCategories(btn("Save", { submits: true, formMethod: "post" })).includes("submit"));
  assert.ok(!riskCategories(btn("Search", { submits: true, formMethod: "get" })).includes("submit"));
});

test("the safety level decides what is blocked", () => {
  const save = btn("Save", { submits: true, formMethod: "post" });
  assert.equal(isRisky(save, "safe").risky, true);
  assert.equal(isRisky(save, "standard").risky, false);
  assert.equal(isRisky(btn("Delete account"), "standard").risky, true);
  assert.equal(isRisky(btn("Pay now"), "standard").risky, true);
  assert.equal(isRisky(btn("Send message"), "standard").risky, false);
  assert.equal(isRisky(btn("Delete account"), "full").risky, false);
  assert.equal(isRisky(btn("Show details"), "safe").risky, false);
});

test("API replay is limited by method and level", () => {
  assert.equal(canReplay("GET", "https://a.test/api/x", "safe"), true);
  assert.equal(canReplay("POST", "https://a.test/api/x", "safe"), false);
  assert.equal(canReplay("POST", "https://a.test/api/x", "standard"), true);
  assert.equal(canReplay("PATCH", "https://a.test/api/x", "standard"), true);
  assert.equal(canReplay("DELETE", "https://a.test/api/x", "standard"), false);
  assert.equal(canReplay("POST", "https://a.test/api/checkout", "standard"), false);
  assert.equal(canReplay("POST", "https://a.test/api/payments/1", "standard"), false);
  assert.equal(canReplay("DELETE", "https://a.test/api/x", "full"), true);
  assert.equal(canSubmitForm("post", "safe"), false);
  assert.equal(canSubmitForm("get", "safe"), true);
  assert.equal(canSubmitForm("post", "standard"), true);
});
