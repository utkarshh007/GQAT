import assert from "node:assert/strict";
import { test } from "node:test";
import { endpointKey, replayVariants } from "../../src/engine/apivariants.ts";
import { curlFor } from "../../src/engine/modes/api.ts";

test("endpoint keys group by method, path and query keys", () => {
  assert.equal(endpointKey({ method: "get", url: "https://a.test/api/search?q=mug&page=2" }), "GET https://a.test/api/search?page&q");
  assert.equal(endpointKey({ method: "GET", url: "https://a.test/api/search?page=9&q=x" }), endpointKey({ method: "GET", url: "https://a.test/api/search?q=mug&page=2" }));
});

test("GET variants change each query parameter, including a quote, and drop credentials", () => {
  const v = replayVariants({ method: "GET", url: "https://a.test/api/search?q=mug" });
  assert.ok(v.some((x) => new URL(x.url).searchParams.get("q") === "'"));
  assert.ok(v.some((x) => !new URL(x.url).searchParams.has("q")));
  assert.ok(v.some((x) => x.credentials === "omit"));
  assert.ok(v.every((x) => x.method === "GET"));
});

test("JSON body variants: missing fields, wrong types, oversized, null, malformed", () => {
  const v = replayVariants({ method: "POST", url: "https://a.test/api/profile", body: JSON.stringify({ displayName: "Ada", age: 3 }), contentType: "application/json" }, 50);
  const names = v.map((x) => x.name);
  for (const n of ['field "displayName" missing', 'field "age" has the wrong type', 'field "displayName" oversized', 'field "age" set to null', "malformed JSON body", "empty JSON body"]) assert.ok(names.includes(n), n);
  assert.deepEqual(JSON.parse(v.find((x) => x.name === 'field "displayName" missing')!.body!), { age: 3 });
  assert.equal(typeof JSON.parse(v.find((x) => x.name === 'field "age" has the wrong type')!.body!).age, "string");
});

test("the variant list is capped but keeps the no-credentials check", () => {
  const v = replayVariants({ method: "POST", url: "https://a.test/api/x", body: JSON.stringify({ a: 1, b: 2, c: 3, d: 4, e: 5 }) }, 5);
  assert.equal(v.length, 5);
  assert.equal(v[4]!.credentials, "omit");
  assert.match(curlFor(v[0]!), /^curl -i -X POST/);
});
