import assert from "node:assert/strict";
import { test } from "node:test";
import { corsVerdict, formPayloads, hashParamNames, isSoft404, LISTING_DIRS, looksLikeDirectoryListing, Pacer, paramNames, redactText, redactUrl, REDIRECT_PARAM, SENSITIVE_FILES, sensitiveParams, sqlErrorIn, storageKeyReason, traceEchoes, withHashParam, withParam, xssMarker } from "../../src/engine/probes.ts";

test("the sensitive path list is fixed at 12 or fewer, and every signature compiles", () => {
  assert.ok(SENSITIVE_FILES.length <= 12);
  for (const f of SENSITIVE_FILES) assert.doesNotThrow(() => new RegExp(f.signature), f.path);
  assert.ok(LISTING_DIRS.length <= 8);
});

test("signatures recognise the real files and not an HTML page", () => {
  const sig = (path: string) => new RegExp(SENSITIVE_FILES.find((f) => f.path === path)!.signature);
  assert.ok(sig("/.env").test("# demo\nDEMO_ONLY=1\nDB_PASSWORD=x\n"));
  assert.ok(sig("/.env").test("APP_KEY=base64:abc"));
  assert.ok(!sig("/.env").test("<!doctype html><html><title>Not found</title>"));
  assert.ok(sig("/.git/config").test("[core]\n\trepositoryformatversion = 0"));
  assert.ok(!sig("/.git/config").test("<!doctype html>"));
  assert.ok(sig("/.git/HEAD").test("ref: refs/heads/main\n"));
  assert.ok(sig("/backup.zip").test("PK\x03\x04rest"));
  assert.ok(sig("/backup.sql").test("-- MySQL dump 10.13\nCREATE TABLE users"));
});

test("directory listings and SQL errors", () => {
  assert.equal(looksLikeDirectoryListing("<html><head><title>Index of /backup/</title>"), true);
  assert.equal(looksLikeDirectoryListing("<h1>Directory listing for /static/</h1>"), true);
  assert.equal(looksLikeDirectoryListing("<title>Forbidden</title>"), false);
  assert.equal(sqlErrorIn("SQLSTATE[42000]: Syntax error or access violation"), "SQLSTATE[42000]");
  assert.match(sqlErrorIn("You have an error in your SQL syntax; check the manual")!, /SQL syntax/);
  assert.match(sqlErrorIn('ERROR: syntax error at or near "\'"')!, /syntax error at or near/);
  assert.equal(sqlErrorIn("No products match."), null);
});

test("the XSS marker is inert markup with a unique attribute and no quotes", () => {
  const m = xssMarker("ab12cd");
  assert.equal(m, "nspab12cd<b data-nsp=ab12cd>nsp</b>");
  assert.ok(!/['"]/.test(m));
  const p = formPayloads("x1");
  assert.deepEqual(
    p.map((x) => x.kind),
    ["markup", "sql", "long", "unicode", "traversal"],
  );
  assert.equal(p[2]!.value.length, 5000);
  assert.ok(p[0]!.value.includes("data-nsp=x1"));
});

test("parameters: names, replacement, redirect-like and sensitive ones", () => {
  assert.deepEqual(paramNames("https://a.test/p?a=1&b=2&a=3"), ["a", "b"]);
  assert.equal(withParam("https://a.test/p?a=1&b=2#h", "a", "x y"), "https://a.test/p?a=x+y&b=2");
  for (const n of ["next", "url", "redirect", "return", "returnTo", "redirect_uri", "to"]) assert.ok(REDIRECT_PARAM.test(n), n);
  assert.ok(!REDIRECT_PARAM.test("q"));
  assert.deepEqual(sensitiveParams("https://a.test/t?order=1&token=abc&password=x"), ["token", "password"]);
  assert.equal(redactUrl("https://a.test/t?order=1&token=abc"), "https://a.test/t?order=1&token=[redacted]");
});

test("storage keys: JWT values and credential-like names (values never returned)", () => {
  assert.equal(storageKeyReason("whatever", "eyJhbGciOiJub25lIn0.eyJkZW1vIjp0cnVlfQ.sig"), "holds a JSON Web Token");
  assert.equal(storageKeyReason("auth_token", "0123456789abcdef0123"), "its name suggests a credential");
  assert.equal(storageKeyReason("theme", "dark"), null);
  assert.equal(storageKeyReason("token", "short"), null);
});

test("CORS verdicts", () => {
  const o = "https://probe.example";
  assert.equal(corsVerdict(o, o, "true", false)!.severity, "critical");
  assert.equal(corsVerdict(o, o, null, false)!.severity, "minor");
  assert.equal(corsVerdict(o, "null", "true", false)!.severity, "major");
  assert.equal(corsVerdict(o, "*", null, true)!.severity, "minor");
  assert.equal(corsVerdict(o, "*", null, false), null);
  assert.equal(corsVerdict(o, "https://app.test", "true", true), null);
  assert.equal(corsVerdict(o, null, null, true), null);
});

test("TRACE echo and soft 404s", () => {
  assert.equal(traceEchoes("TRACE / HTTP/1.1\r\nHost: a.test\r\nX-Netras-Replay: p1", "X-Netras-Replay"), true);
  assert.equal(traceEchoes("<!doctype html><title>Home</title>", "X-Netras-Replay"), false);
  const base = { status: 200, size: 5000, type: "text/html; charset=utf-8" };
  assert.equal(isSoft404({ status: 200, size: 5010, type: "text/html" }, base), true);
  assert.equal(isSoft404({ status: 200, size: 60, type: "text/plain" }, base), false);
  assert.equal(isSoft404({ status: 200, size: 5000, type: "text/html" }, { ...base, status: 404 }), false);
});

test("the pacer keeps probes at or under 4 per second", () => {
  let now = 1000;
  const p = new Pacer(4, () => now);
  assert.equal(p.reserve(), 0);
  assert.equal(p.reserve(), 250);
  assert.equal(p.reserve(), 500);
  now += 2000;
  assert.equal(p.reserve(), 0);
});

test("redactText hides sensitive URL parameter values anywhere in a text", () => {
  assert.equal(redactText("Pages: /track?order=1001&token=f00dfeed1234, /find?q=mug"), "Pages: /track?order=1001&token=[redacted], /find?q=mug");
  assert.equal(redactText("Open https://a.test/login?next=/x&password=hunter2"), "Open https://a.test/login?next=/x&password=[redacted]");
  assert.equal(redactText("already token=[redacted] and ?token=[redacted]"), "already token=[redacted] and ?token=[redacted]");
  assert.equal(redactText("/search?keyword=abc&monkey=1"), "/search?keyword=abc&monkey=1");
});

test("sqlErrorIn recognises SQLite, MySQLi and SQL Server error text", () => {
  assert.equal(sqlErrorIn('{"error":{"message":"SQLITE_ERROR: unrecognized token"}}'), "SQLITE_ERROR");
  assert.match(sqlErrorIn("Warning: mysqli_fetch_array() expects parameter 1")!, /mysqli_fetch_array/);
  assert.match(sqlErrorIn("Incorrect syntax near 'x'.")!, /Incorrect syntax near/);
  assert.equal(sqlErrorIn("Showing results for SQLite tutorials"), null);
});

test("hash-route params are read and set inside the hash, leaving the query alone", () => {
  assert.deepEqual(hashParamNames("http://x.test/#/search?q=mug&page=2"), ["q", "page"]);
  assert.deepEqual(hashParamNames("http://x.test/#/search"), []);
  assert.deepEqual(hashParamNames("http://x.test/?a=1"), []);
  assert.equal(withHashParam("http://x.test/?a=1#/search?q=mug", "q", "tea"), "http://x.test/?a=1#/search?q=tea");
  assert.equal(withHashParam("http://x.test/#/search", "q", "a b"), "http://x.test/#/search?q=a+b");
});
