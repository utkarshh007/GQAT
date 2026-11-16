import assert from "node:assert/strict";
import { test } from "node:test";
import {
  booleanDiffers,
  bypassConfirms,
  commandDelayPayload,
  ldapErrorIn,
  matchesPasswd,
  ormErrorIn,
  splitInjected,
  splitPayload,
  SPLIT_HEADER,
  sqliFalse,
  sqliTrue,
  timingSuspicious,
  xpathErrorIn,
} from "../../src/engine/security/injectionpayloads.ts";

test("SQLi boolean payloads and a clear, repeatable differential", () => {
  assert.equal(sqliTrue("1"), "1' OR '1'='1");
  assert.equal(sqliFalse("1"), "1' AND '1'='2");
  // All products vs none: a clear difference.
  assert.equal(booleanDiffers({ status: 200, size: 800 }, { status: 200, size: 120 }), true);
  // Marginal difference or a 5xx: not reported.
  assert.equal(booleanDiffers({ status: 200, size: 810 }, { status: 200, size: 800 }), false);
  assert.equal(booleanDiffers({ status: 500, size: 800 }, { status: 200, size: 120 }), false);
  // A changed status also counts.
  assert.equal(booleanDiffers({ status: 200, size: 300 }, { status: 404, size: 300 }), true);
});

test("NoSQL operator bypass verdict", () => {
  assert.equal(bypassConfirms({ status: 401, size: 50 }, { status: 200, size: 300 }), true); // auth bypass
  assert.equal(bypassConfirms({ status: 200, size: 120 }, { status: 200, size: 900 }), true); // filter bypass
  assert.equal(bypassConfirms({ status: 200, size: 120 }, { status: 200, size: 130 }), false); // marginal
  assert.equal(bypassConfirms({ status: 401, size: 50 }, { status: 401, size: 50 }), false);
});

test("command injection timing differential", () => {
  assert.equal(commandDelayPayload("127.0.0.1"), "127.0.0.1;sleep");
  assert.equal(timingSuspicious([40, 55], [960, 980]), true);
  assert.equal(timingSuspicious([40, 55], [60, 80]), false);
  assert.equal(timingSuspicious([900], [1300]), false); // too few samples
});

test("file inclusion passwd signature matches only a real passwd shape", () => {
  assert.equal(matchesPasswd("root:x:0:0:root:/root:/bin/bash\n"), true);
  assert.equal(matchesPasswd("Welcome to the Acme document service."), false);
});

test("LDAP, XPath and ORM error recognition", () => {
  assert.match(ldapErrorIn("javax.naming.PartialResultException: ... LDAP: error code 32 - No Such Object")!, /LDAP: error code 32|javax\.naming/);
  assert.equal(ldapErrorIn("User admin found."), null);
  assert.match(xpathErrorIn("org.jaxen.XPathSyntaxException: Expected token but got end of input")!, /jaxen|Expected token/);
  assert.equal(xpathErrorIn("No books match."), null);
  assert.match(ormErrorIn('SequelizeDatabaseError: syntax error at or near "name\'"')!, /SequelizeDatabaseError/);
  // The plain SQL error text is NOT an ORM error (that stays sql-error-disclosure).
  assert.equal(ormErrorIn("You have an error in your SQL syntax"), null);
});

test("response splitting: the injected marker header is recognised", () => {
  const payload = splitPayload("ab12");
  assert.ok(payload.includes("%0d%0a"));
  assert.ok(payload.includes(SPLIT_HEADER));
  assert.equal(splitInjected({ [SPLIT_HEADER]: "ab12" }, "ab12"), true);
  assert.equal(splitInjected({ "content-type": "text/html" }, "ab12"), false);
});

test("NoSQL: a big page that only echoes the longer URL is not a bypass", () => {
  // The Tabletop /tracker case: 315463 -> 315558 bytes, because the page repeats its own URL.
  assert.equal(bypassConfirms({ status: 200, size: 315463 }, { status: 200, size: 315558 }), false);
  // A harmless extra key grows the page just as much: the URL, not a query, made the difference.
  assert.equal(bypassConfirms({ status: 200, size: 1200 }, { status: 200, size: 2400 }, { status: 200, size: 2390 }), false);
  // A real filter bypass beats the control too.
  assert.equal(bypassConfirms({ status: 200, size: 1200 }, { status: 200, size: 9000 }, { status: 200, size: 1210 }), true);
  // An auth bypass only counts when the control stays refused.
  assert.equal(bypassConfirms({ status: 401, size: 50 }, { status: 200, size: 300 }, { status: 401, size: 50 }), true);
  assert.equal(bypassConfirms({ status: 401, size: 50 }, { status: 200, size: 300 }, { status: 200, size: 300 }), false);
});
