import assert from "node:assert/strict";
import { test } from "node:test";
import { trustedSender } from "../../src/shared/trust.ts";

const ID = "abcdefghijklmnopabcdefghijklmnop";

test("only the extension's own pages may send commands", () => {
  assert.equal(trustedSender({ id: ID, url: `chrome-extension://${ID}/panel.html` }, ID), true);
  // A content script or web page reports a web URL even with our id.
  assert.equal(trustedSender({ id: ID, url: "https://evil.example/" }, ID), false);
  // Another extension.
  assert.equal(trustedSender({ id: "other", url: "chrome-extension://other/page.html" }, ID), false);
  // Our id in another extension's URL, or no URL at all.
  assert.equal(trustedSender({ id: ID, url: `chrome-extension://other/x?${ID}` }, ID), false);
  assert.equal(trustedSender({ id: ID }, ID), false);
});
