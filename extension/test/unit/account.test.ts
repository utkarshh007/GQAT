import assert from "node:assert/strict";
import { test } from "node:test";
import { BLOCK_REASONS, serverOrigin } from "../../src/shared/account.ts";

test("server addresses: https anywhere, plain http only for this computer", () => {
  assert.equal(serverOrigin("https://portal.spidernetra.example/portal#/x"), "https://portal.spidernetra.example");
  assert.equal(serverOrigin("http://127.0.0.1:8787"), "http://127.0.0.1:8787");
  assert.equal(serverOrigin("http://localhost:8787/"), "http://localhost:8787");
  assert.equal(serverOrigin("http://portal.spidernetra.example"), null, "no plain http over the network");
  assert.equal(serverOrigin("javascript:alert(1)"), null);
  assert.equal(serverOrigin("not a url"), null);
});

test("every refusal the server can send has a plain-language explanation", () => {
  for (const code of ["quota_exhausted", "subscription_inactive", "organization_suspended", "concurrency_limit", "authorization_required", "target_restricted", "target_not_authorized", "signed_out"]) {
    assert.ok(BLOCK_REASONS[code], code);
  }
});
