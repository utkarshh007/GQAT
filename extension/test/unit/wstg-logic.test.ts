import assert from "node:assert/strict";
import { test } from "node:test";
import { acceptedInvalid, noRateLimit, scriptsMissingSri, timingLeaks, unsignedClientValue } from "../../src/engine/security/logichelpers.ts";

test("timing leak is conservative (valid reliably slower than invalid)", () => {
  assert.equal(timingLeaks([300, 320, 310], [40, 50, 45]).leaks, true);
  // Overlapping samples are not a leak.
  assert.equal(timingLeaks([300, 40], [45, 310]).leaks, false);
  // Too few samples.
  assert.equal(timingLeaks([300], [40]).leaks, false);
});

test("no rate limiting across a burst", () => {
  assert.equal(noRateLimit([200, 200, 200, 200, 200]), true);
  assert.equal(noRateLimit([200, 200, 429, 200]), false);
  assert.equal(noRateLimit([200, 200]), false); // not enough samples
});

test("acceptance of logically-invalid data", () => {
  assert.equal(acceptedInvalid(200, "order placed NSP-ACCEPTED qty=-5"), true);
  assert.equal(acceptedInvalid(400, "rejected: quantity must be positive"), false);
  assert.equal(acceptedInvalid(200, "ok"), false);
});

test("unsigned client-controlled security value", () => {
  assert.deepEqual(unsignedClientValue('<form><input type="hidden" name="price" value="9.99"></form>'), { field: "price" });
  // With an integrity token present, it is not flagged.
  assert.equal(unsignedClientValue('<form><input type="hidden" name="price" value="9.99"><input type="hidden" name="signature" value="ab12"></form>'), null);
  assert.equal(unsignedClientValue('<input type="text" name="price">'), null);
});

test("third-party scripts missing SRI", () => {
  const html = '<script src="https://cdn.other.test/a.js"></script><script src="https://cdn.other.test/b.js" integrity="sha384-x"></script><script src="/local.js"></script>';
  assert.deepEqual(scriptsMissingSri(html, "https://app.test"), ["cdn.other.test"]);
});
