import assert from "node:assert/strict";
import { test } from "node:test";
import { cacheAllowsSensitive, DEFAULT_CREDENTIALS, enumerationDiffers, insecurePersistentCookie, predictableTokenShape, SQLI_LOGIN_PAYLOADS, weakResetToken, weakSecurityQuestions } from "../../src/engine/security/authnhelpers.ts";
import { areaWindow, testWindow } from "../../src/engine/security/run.ts";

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

test("SQL injection login payloads are a small, bounded, distinct set that each carry SQL", () => {
  assert.ok(SQLI_LOGIN_PAYLOADS.length >= 6 && SQLI_LOGIN_PAYLOADS.length <= 12);
  const keys = SQLI_LOGIN_PAYLOADS.map((p) => `${p.user}\u0000${p.pass}`);
  assert.equal(new Set(keys).size, keys.length);
  for (const p of SQLI_LOGIN_PAYLOADS) assert.match(`${p.user} ${p.pass ?? ""}`, /['"]/, `${p.user} / ${p.pass} has no quote`);
  // The classic comment-out-the-password payload goes first, with a random (wrong) password.
  assert.deepEqual(SQLI_LOGIN_PAYLOADS[0], { user: "admin' --", pass: null });
});

test("SQL injection login payloads bypass a login query built by joining strings", () => {
  // A naive "WHERE username='U' AND password='P'" against users {admin: s3cret}; true when the payload signs in.
  const bypasses = (user: string, pass: string) => {
    const sql = `username='${user}' AND password='${pass}'`.replace(/\s*(--|#|\/\*).*$/, "");
    if (/'\s*or\s*'?1'?\s*=\s*'?1/i.test(sql)) return true;
    return sql === "username='admin'" || sql === "username='admin')";
  };
  const hits = SQLI_LOGIN_PAYLOADS.filter((p) => bypasses(p.user, p.pass ?? "wrong-x"));
  // Most of the set defeats this single-quote model; the double-quote variant is there for databases that accept it.
  assert.ok(hits.length >= 5, `only ${hits.length} payloads bypass the naive query`);
  assert.equal(bypasses("admin", "wrong-x"), false);
});

test("a security test's window is its weighted share, raised by minMs but never past the area's end", () => {
  // 30 s left for weights 3 + 1 + 1 + 1: a 15 s share, no minimum.
  assert.equal(testWindow(30000, { weight: 3 }, [{ weight: 3 }, {}, {}, {}]), 15000);
  // A 90 s minimum on a 10 s share is raised, taking the time from the tests after it in the SAME area.
  assert.equal(testWindow(120000, { weight: 4, minMs: 90000 }, [{ weight: 4 }, {}, {}, {}, {}]), 90000);
  // ...but it can never exceed what the area has left: that unbounded borrow is what starved later areas.
  assert.equal(testWindow(20000, { weight: 4, minMs: 90000 }, [{ weight: 4 }, {}, {}, {}, {}]), 20000);
  // Never under 1.2 s.
  assert.equal(testWindow(500, {}, [{}, {}]), 1200);
});

test("an area's window is weighted by the tests it holds, and unused time flows to later areas", () => {
  // Three areas of weight 2 / 3 / 5: the first gets 2/10 of the 100 s left.
  assert.equal(areaWindow(100000, 2, 10), 20000);
  // Once the first two have run, the last area's restWeight is its own: it may use everything that is left.
  assert.equal(areaWindow(70000, 5, 5), 70000);
  assert.equal(areaWindow(1000, 1, 0), 1000);
});
