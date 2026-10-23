import assert from "node:assert/strict";
import { test } from "node:test";
import { base64Len, looksLikeCbcBlob, paddingOracleConfirms, paddingPhrase, sensitiveFieldIn, tamperBase64, weakProtocol } from "../../src/engine/security/cryptohelpers.ts";

const VALID_BLOB = "A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4";

test("weak protocol detection (protocol-only, browser-visible)", () => {
  assert.match(weakProtocol("TLS 1.1")!, /older than TLS 1\.2/);
  assert.match(weakProtocol("SSL 3.0")!, /SSL/);
  assert.equal(weakProtocol("TLS 1.2"), null);
  assert.equal(weakProtocol("TLS 1.3"), null);
  assert.equal(weakProtocol(undefined), null);
});

test("base64 byte length and CBC-blob recognition", () => {
  assert.equal(base64Len(VALID_BLOB), 48); // 48 bytes = 3 AES blocks
  assert.equal(base64Len("QQ=="), 1);
  assert.equal(looksLikeCbcBlob(VALID_BLOB), true);
  assert.equal(looksLikeCbcBlob("short"), false);
  assert.equal(looksLikeCbcBlob("not base64 at all!!"), false);
  assert.equal(looksLikeCbcBlob("QQ=="), false); // too small / not block-aligned
});

test("tampering one byte keeps the length and changes only the last block", () => {
  const t = tamperBase64(VALID_BLOB);
  assert.equal(t.length, VALID_BLOB.length);
  assert.notEqual(t, VALID_BLOB);
  assert.equal(t.slice(0, -1), VALID_BLOB.slice(0, -1));
});

test("padding-oracle verdict: a distinguishable error on a one-byte change", () => {
  assert.equal(paddingOracleConfirms({ status: 200, size: 300, body: "valid" }, { status: 400, size: 280, body: "Padding is invalid (bad block)." }), true);
  // Stable response (no distinguishable difference): not a padding oracle.
  assert.equal(paddingOracleConfirms({ status: 200, size: 300, body: "valid" }, { status: 200, size: 300, body: "valid" }), false);
  // Original must be accepted.
  assert.equal(paddingOracleConfirms({ status: 400, size: 10, body: "x" }, { status: 400, size: 10, body: "Padding invalid" }), false);
  assert.match(paddingPhrase("Padding is invalid (bad block).")!, /padding/i);
});

test("sensitive form field recognition", () => {
  assert.equal(sensitiveFieldIn(["username", "password"]), "password");
  assert.equal(sensitiveFieldIn(["order", "session_token"]), "session_token");
  assert.equal(sensitiveFieldIn(["name", "email"]), null);
});
