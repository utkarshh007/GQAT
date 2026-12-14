import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalUrl, inScope, isProductionLike, normalizeScope, permissionPatterns, scopeRoot, urlPattern } from "../../src/engine/scope.ts";

test("inScope matches origin, protocol and port exactly", () => {
  const scope = ["https://staging.acme.test"];
  assert.equal(inScope("https://staging.acme.test/a/b?x=1#h", scope), true);
  assert.equal(inScope("http://staging.acme.test/", scope), false);
  assert.equal(inScope("https://staging.acme.test:8443/", scope), false);
  assert.equal(inScope("https://evil.test/?u=https://staging.acme.test", scope), false);
  assert.equal(inScope("https://staging.acme.test.evil.test/", scope), false);
  assert.equal(inScope("mailto:a@b.c", scope), false);
  assert.equal(inScope("javascript:alert(1)", scope), false);
  assert.equal(inScope("not a url", scope), false);
});

test("an http:// scope also covers the same site upgraded to https://, never the reverse", () => {
  assert.equal(inScope("https://testfire.net/login.jsp", ["http://testfire.net"]), true);
  assert.equal(inScope("https://testfire.net:8443/", ["http://testfire.net"]), false);
  assert.equal(inScope("https://localhost/", ["http://localhost:4517"]), false);
  assert.equal(inScope("https://other.test/", ["http://testfire.net"]), false);
  assert.equal(inScope("http://testfire.net/", ["https://testfire.net"]), false);
});

test("inScope supports subdomain wildcards and path prefixes", () => {
  assert.equal(inScope("https://a.acme.test/", ["https://*.acme.test"]), true);
  assert.equal(inScope("https://acme.test/", ["https://*.acme.test"]), true);
  assert.equal(inScope("https://notacme.test/", ["https://*.acme.test"]), false);
  const scope = ["http://localhost:3000/app"];
  assert.equal(inScope("http://localhost:3000/app", scope), true);
  assert.equal(inScope("http://localhost:3000/app/users", scope), true);
  assert.equal(inScope("http://localhost:3000/application", scope), false);
  assert.equal(inScope("http://localhost:3000/", scope), false);
});

test("normalizeScope adds a protocol, drops junk and duplicates", () => {
  assert.deepEqual(normalizeScope(["localhost:4517", "staging.acme.test", " ", "ftp://x.test", "https://staging.acme.test/"]), ["http://localhost:4517", "https://staging.acme.test"]);
  assert.equal(scopeRoot(["http://localhost:4517"]), "http://localhost:4517/");
});

test("permission patterns cover only the scope hosts", () => {
  assert.deepEqual(permissionPatterns(["http://localhost:4517", "https://*.acme.test/app"]), ["http://localhost/*", "https://*.acme.test/*"]);
});

test("production detection", () => {
  assert.equal(isProductionLike(["https://www.acme.com"]), true);
  assert.equal(isProductionLike(["https://staging.acme.com"]), false);
  assert.equal(isProductionLike(["https://acme-dev.example.com"]), false);
  assert.equal(isProductionLike(["https://qa.acme.com"]), false);
  assert.equal(isProductionLike(["https://uat1.acme.com"]), false);
  assert.equal(isProductionLike(["http://localhost:3000"]), false);
  assert.equal(isProductionLike(["http://127.0.0.1:8080"]), false);
  assert.equal(isProductionLike(["https://latest.acme.com"]), true, "'test' inside another word does not count");
  assert.equal(isProductionLike(["http://localhost:3000", "https://shop.acme.com"]), true);
});

test("canonical URLs and patterns", () => {
  assert.equal(canonicalUrl("https://a.test/x?y=1#frag"), "https://a.test/x?y=1");
  assert.equal(urlPattern("https://a.test/orders/123/items/4?x=1"), "/orders/:n/items/:n");
});

test("one page has one canonical URL, however it was linked", () => {
  const same = (a: string, b: string) => assert.equal(canonicalUrl(a), canonicalUrl(b), `${a} and ${b} are one page`);
  // The four ways the same page gets linked twice and counted twice.
  same("https://a.test/about/", "https://a.test/about");
  same("https://a.test/about?utm_source=news&utm_campaign=spring", "https://a.test/about");
  same("https://a.test/about?b=2&a=1", "https://a.test/about?a=1&b=2");
  same("https://a.test/about#section", "https://a.test/about");
  same("https://a.test/about?", "https://a.test/about");
  same("https://A.TEST/about", "https://a.test/about");
  same("https://a.test:443/about", "https://a.test/about");
  // Several at once, which is what a real campaign link looks like.
  same("https://a.test/about/?utm_medium=cpc&ref=1&gclid=xyz#top", "https://a.test/about?ref=1");

  const differ = (a: string, b: string) => assert.notEqual(canonicalUrl(a), canonicalUrl(b), `${a} and ${b} are different pages`);
  // Conservative: these can genuinely serve different responses, and the audit tests some of them on purpose.
  differ("http://a.test/about", "https://a.test/about");
  differ("https://www.a.test/about", "https://a.test/about");
  differ("https://a.test/About", "https://a.test/about");
  differ("https://a.test/item?id=1", "https://a.test/item?id=2");
  differ("https://a.test/a", "https://a.test/b");
  // The root keeps its slash rather than becoming an empty path.
  assert.equal(canonicalUrl("https://a.test/"), "https://a.test/");
  assert.equal(canonicalUrl("https://a.test"), "https://a.test/");
  // Not a URL at all: handed back untouched rather than thrown away.
  assert.equal(canonicalUrl("javascript:void(0)"), "javascript:void(0)");
  assert.equal(canonicalUrl("not a url"), "not a url");
});
