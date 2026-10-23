import assert from "node:assert/strict";
import { test } from "node:test";
import { isSessionCookieName, longLivedSessionCookie, looksWeakSessionId, sessionIdsInUrls, shannonEntropyBits } from "../../src/engine/security/sessionhelpers.ts";

test("session/auth cookie name recognition", () => {
  for (const n of ["sid", "SESSIONID", "JSESSIONID", "PHPSESSID", "connect.sid", "auth", "token"]) assert.equal(isSessionCookieName(n), true, n);
  for (const n of ["theme", "cart_count", "lang", "csrf_unrelated_x"]) assert.equal(isSessionCookieName(n), false, n);
});

test("entropy estimate grows with length and variety", () => {
  assert.ok(shannonEntropyBits("1234") < shannonEntropyBits("a1b2c3d4e5f6a1b2c3d4"));
  assert.equal(shannonEntropyBits(""), 0);
});

test("weak session id shape detection (value is only judged, never echoed)", () => {
  assert.equal(looksWeakSessionId("1024").weak, true); // too short + numeric
  assert.equal(looksWeakSessionId("100045").weak, true); // sequential/numeric
  assert.equal(looksWeakSessionId("aaaaaaaaaaaaaaaaaaaa").weak, true); // low variety
  const strong = looksWeakSessionId("3f8a1c0b9d2e4f6a7b8c1d0e5a4b3c2f");
  assert.equal(strong.weak, false);
  assert.match(looksWeakSessionId("1024").reason, /short/);
});

test("session ids exposed in page URLs (names only, no values)", () => {
  const body = `<a href="/resume?jsessionid=ABC123DEF456">go</a> <a href="/x?ref=home">ok</a> <img src="/t?sid=ZZZ">`;
  const hits = sessionIdsInUrls(body);
  const params = hits.map((h) => h.param).sort();
  assert.deepEqual(params, ["jsessionid", "sid"]);
  // The value must not be carried in the result.
  assert.ok(!JSON.stringify(hits).includes("ABC123DEF456"));
  assert.deepEqual(sessionIdsInUrls(`<a href="/x?ref=home">ok</a>`), []);
});

test("over-long session cookie lifetime", () => {
  const now = Date.now() / 1000;
  assert.match(longLivedSessionCookie({ name: "sessionid", expires: now + 400 * 86400, session: false })!, /persists for about/);
  assert.equal(longLivedSessionCookie({ name: "sess", expires: now + 600, session: false }), null); // short-lived
  assert.equal(longLivedSessionCookie({ name: "sessionid", session: true }), null); // pure session cookie
  assert.equal(longLivedSessionCookie({ name: "theme", expires: now + 400 * 86400, session: false }), null); // not a session cookie
});
