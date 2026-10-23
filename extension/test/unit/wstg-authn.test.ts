import assert from "node:assert/strict";
import { test } from "node:test";
import { cacheAllowsSensitive, DEFAULT_CREDENTIALS, enumerationDiffers, insecurePersistentCookie, predictableTokenShape, weakResetToken, weakSecurityQuestions } from "../../src/engine/security/authnhelpers.ts";

test("default credentials are a small, bounded, well-known set", () => {
  assert.ok(DEFAULT_CREDENTIALS.length <= 4);
  assert.deepEqual(DEFAULT_CREDENTIALS[0], { user: "admin", pass: "admin" });
});

test("username enumeration: status or message reveals account existence", () => {
  assert.equal(enumerationDiffers({ status: 200, body: "reset link sent" }, { status: 404, body: "no account found" }).differs, true);
  assert.equal(enumerationDiffers({ status: 401, body: "wrong password" }, { status: 401, body: "no such user" }).differs, true);
  // A generic, identical response for both (the safe case) does not differ.
  assert.equal(enumerationDiffers({ status: 200, body: "If that account exists we sent a link" }, { status: 200, body: "If that account exists we sent a link" }).differs, false);
});

test("weak security questions are recognised; strong ones are not", () => {
  assert.ok(weakSecurityQuestions("What is your favourite colour?").length >= 1);
  assert.ok(weakSecurityQuestions("What is your pet's name and mother's maiden name?").length >= 2);
  assert.deepEqual(weakSecurityQuestions("Enter the 6-digit code from your authenticator app"), []);
});

test("predictable token shape (value never echoed)", () => {
  assert.ok(predictableTokenShape("12345"));
  assert.ok(predictableTokenShape("987654321"));
  // base64 of "demo@acme.test:member" is reversible account data, not a random token.
  const enc = Buffer.from("demo@acme.test:member").toString("base64");
  assert.ok(predictableTokenShape(enc));
  assert.equal(predictableTokenShape("3f8a1c0b9d2e4f6a7b8c1d0e5a4b3c2f"), null);
});

test("insecure persistent remember-me cookie", () => {
  const now = Date.now() / 1000;
  assert.match(insecurePersistentCookie({ name: "remember", httpOnly: false, expires: now + 365 * 86400, session: false, value: "99999999" }, now)!, /lasts about/);
  // HttpOnly + random + long-lived is acceptable here (only shape is judged).
  assert.equal(insecurePersistentCookie({ name: "remember", httpOnly: true, expires: now + 365 * 86400, session: false, value: "3f8a1c0b9d2e4f6a7b8c1d0e5a4b3c2f" }, now), null);
  // Short-lived is fine.
  assert.equal(insecurePersistentCookie({ name: "remember", httpOnly: false, expires: now + 600, session: false, value: "99999999" }, now), null);
});

test("cacheable sensitive page detection", () => {
  assert.equal(cacheAllowsSensitive("public, max-age=600"), true);
  assert.equal(cacheAllowsSensitive(undefined), true);
  assert.equal(cacheAllowsSensitive("no-store"), false);
  assert.equal(cacheAllowsSensitive("private, no-cache"), false);
});

test("weak reset token shape", () => {
  assert.match(weakResetToken("12345")!, /characters long|numeric/);
  assert.match(weakResetToken("00000000000")!, /numeric/);
  assert.equal(weakResetToken("9f2c7a1b4e8d3c6a0f5e2b9d4c1a7e3b"), null);
});
