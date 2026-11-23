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

test("in Firefox the extension's address is moz-extension://<install UUID>/ and the id is the add-on id", () => {
  const FID = "spidernetra@netras.io";
  const BASE = "moz-extension://1b2c3d4e-0000-4abc-8def-0123456789ab/";
  assert.equal(trustedSender({ id: FID, url: `${BASE}panel.html` }, FID, BASE), true);
  // Another add-on's page, a web page, or our id from a different install's address.
  assert.equal(trustedSender({ id: FID, url: "moz-extension://99999999-0000-4abc-8def-0123456789ab/panel.html" }, FID, BASE), false);
  assert.equal(trustedSender({ id: FID, url: "https://evil.example/" }, FID, BASE), false);
  assert.equal(trustedSender({ id: "other@addon", url: `${BASE}panel.html` }, FID, BASE), false);
});
