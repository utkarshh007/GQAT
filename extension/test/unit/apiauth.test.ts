import assert from "node:assert/strict";
import { test } from "node:test";
import { looksLikeSignIn } from "../../src/engine/modes/api.ts";

test("a sign-in page is not data served without credentials", () => {
  assert.equal(looksLikeSignIn('<form><input name="email"><input type="password" name="password"></form>'), true);
  assert.equal(looksLikeSignIn('{"user":{"email":"a@b.c"}}'), false);
});
