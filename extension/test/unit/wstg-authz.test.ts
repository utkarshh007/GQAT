import assert from "node:assert/strict";
import { test } from "node:test";
import { belongsToOther, matchesPasswdSig, oauthWeaknesses } from "../../src/engine/security/authzhelpers.ts";

test("passwd traversal signature (content never stored)", () => {
  assert.equal(matchesPasswdSig("root:x:0:0:root:/root:/bin/bash\n"), true);
  assert.equal(matchesPasswdSig("daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"), true);
  assert.equal(matchesPasswdSig("just a normal page"), false);
});

test("a response belonging to another object/user is detected by markers", () => {
  assert.equal(belongsToOther("invoice owner=other total=...", "owner=self", "owner=other"), true);
  assert.equal(belongsToOther("invoice owner=self total=...", "owner=self", "owner=other"), false);
});

test("oauth authorize URL weaknesses", () => {
  const bad = oauthWeaknesses("https://idp.test/authorize?client_id=x&response_type=token&redirect_uri=*&scope=all");
  assert.ok(bad.some((w) => /state/.test(w)));
  assert.ok(bad.some((w) => /implicit flow/.test(w)));
  assert.ok(bad.some((w) => /wildcard/.test(w)));
  assert.ok(bad.some((w) => /scope/.test(w)));
  const ok = oauthWeaknesses("https://idp.test/authorize?client_id=x&response_type=code&redirect_uri=https%3A%2F%2Fapp.test%2Fcb&scope=openid%20profile&state=9f2c7a1b4e8d3c6a");
  assert.deepEqual(ok, []);
  assert.deepEqual(oauthWeaknesses("not a url"), []);
});
