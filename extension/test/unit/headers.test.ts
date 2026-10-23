import assert from "node:assert/strict";
import { test } from "node:test";
import { analyzeGeneralHeaders, analyzeSecurityHeaders, compressible, cookieProblems, groupIssues, hstsMaxAge, isLocalHost, isSessionLikeCookie, isTrackingCookie, lowerHeaders, preventsCaching, tlsProblems, weakScriptPolicy } from "../../src/engine/headers.ts";

const kinds = (h: Record<string, string>, https = true) => analyzeSecurityHeaders(h, { https }).map((i) => i.kind);

test("lowerHeaders lower-cases names and joins repeated values", () => {
  assert.deepEqual(lowerHeaders({ "Content-Type": "text/html", "X-A": ["1", "2"] }), { "content-type": "text/html", "x-a": "1\n2" });
  assert.deepEqual(lowerHeaders(undefined), {});
});

test("a bare response misses every security header; HSTS only counts on HTTPS", () => {
  assert.deepEqual(kinds({}), ["missing-hsts", "missing-csp", "missing-frame-protection", "missing-nosniff", "missing-referrer-policy", "missing-permissions-policy", "missing-coop"]);
  assert.ok(!kinds({}, false).includes("missing-hsts"));
});

test("a well-configured response has no security header issues", () => {
  const h = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
    "cross-origin-opener-policy": "same-origin",
  };
  assert.deepEqual(kinds(h), []);
});

test("HSTS max-age under six months is weak", () => {
  assert.equal(hstsMaxAge("max-age=300"), 300);
  assert.equal(hstsMaxAge("includeSubDomains"), null);
  const i = analyzeSecurityHeaders({ "strict-transport-security": "max-age=86400" }, { https: true }).find((x) => x.kind === "weak-hsts");
  assert.ok(i && /86400 s \(1 days\)/.test(i.problem));
});

test("CSP with unsafe-inline or * in script sources is weak; nonces neutralise unsafe-inline", () => {
  assert.match(weakScriptPolicy("script-src 'self' 'unsafe-inline'")!, /unsafe-inline/);
  assert.match(weakScriptPolicy("default-src *")!, /default-src allows \*/);
  assert.equal(weakScriptPolicy("script-src 'self' 'unsafe-inline' 'nonce-r4nd'"), null);
  assert.match(weakScriptPolicy("img-src 'self'")!, /no script-src or default-src/);
  assert.ok(kinds({ "content-security-policy": "script-src *" }).includes("weak-csp"));
});

test("frame protection: XFO DENY/SAMEORIGIN or CSP frame-ancestors", () => {
  assert.ok(!kinds({ "x-frame-options": "SAMEORIGIN" }).includes("missing-frame-protection"));
  assert.ok(!kinds({ "content-security-policy": "default-src 'self'; frame-ancestors 'self'" }).includes("missing-frame-protection"));
  assert.ok(kinds({ "x-frame-options": "ALLOW-FROM https://a.test" }).includes("missing-frame-protection"));
});

test("report-only CSP is still missing", () => {
  const i = analyzeSecurityHeaders({ "content-security-policy-report-only": "default-src 'self'" }, { https: false }).find((x) => x.kind === "missing-csp");
  assert.ok(i && /report-only/.test(i.problem));
});

test("general headers: version disclosure, powered-by, content type and charset", () => {
  const k = (h: Record<string, string>, html = true, meta = false) => analyzeGeneralHeaders(h, { html, hasMetaCharset: meta }).map((i) => i.kind);
  assert.deepEqual(k({ server: "Apache/2.4.41 (Ubuntu)", "x-powered-by": "PHP/7.4.3", "content-type": "text/html; charset=utf-8" }), ["server-version-disclosure", "powered-by-disclosure"]);
  assert.deepEqual(k({ server: "nginx", "content-type": "text/html; charset=utf-8" }), []);
  assert.deepEqual(k({}), ["missing-content-type"]);
  assert.deepEqual(k({ "content-type": "text/html" }), ["missing-charset"]);
  assert.deepEqual(k({ "content-type": "text/html" }, true, true), []);
  assert.deepEqual(k({ "content-type": "application/json" }, false), []);
});

test("caching and compressibility helpers", () => {
  assert.equal(preventsCaching({ "cache-control": "private, no-store" }), true);
  assert.equal(preventsCaching({ "cache-control": "no-cache" }), false);
  assert.equal(compressible("text/html"), true);
  assert.equal(compressible("application/javascript"), true);
  assert.equal(compressible("image/png"), false);
});

test("session-like and tracking cookies are told apart", () => {
  for (const n of ["session_id", "PHPSESSID", "connect.sid", "sid", "auth_token", "remember_me", "JSESSIONID"]) assert.equal(isSessionLikeCookie(n), true, n);
  for (const n of ["_ga", "theme", "consent", "lang"]) assert.equal(isSessionLikeCookie(n), false, n);
  for (const n of ["_ga", "_ga_ABC123", "_gid", "_fbp", "_hjSessionUser_1", "__utma", "_gcl_au"]) assert.equal(isTrackingCookie(n), true, n);
  assert.equal(isTrackingCookie("session_id"), false);
});

test("cookie flags: session cookies readable by script are major", () => {
  const base = { domain: "a.test", path: "/", secure: true, httpOnly: true, sameSite: "Lax" };
  assert.equal(cookieProblems({ ...base, name: "session_id" }, true), null);
  const p = cookieProblems({ ...base, name: "session_id", httpOnly: false }, true)!;
  assert.equal(p.severity, "major");
  assert.match(p.problems[0]!, /HttpOnly/);
  assert.equal(cookieProblems({ ...base, name: "theme", httpOnly: false }, true), null);
  assert.equal(cookieProblems({ ...base, name: "theme", secure: false }, true)!.severity, "minor");
  assert.equal(cookieProblems({ ...base, name: "theme", secure: false }, false), null);
  assert.match(cookieProblems({ ...base, name: "x", secure: false, sameSite: "None" }, false)!.problems[0]!, /SameSite=None/);
});

test("TLS: old protocols and certificates near expiry", () => {
  const now = Date.UTC(2026, 0, 1) / 1000;
  assert.deepEqual(tlsProblems({ protocol: "TLS 1.3", validTo: now + 90 * 86400 }, now), []);
  assert.equal(tlsProblems({ protocol: "TLS 1.0" }, now)[0]!.kind, "weak-tls");
  const soon = tlsProblems({ protocol: "TLS 1.2", validTo: now + 5 * 86400 }, now)[0]!;
  assert.equal(soon.kind, "certificate-expiring");
  assert.equal(soon.severity, "major");
  assert.equal(tlsProblems({ protocol: "TLS 1.2", validTo: now + 20 * 86400 }, now)[0]!.severity, "minor");
  assert.equal(tlsProblems({ validTo: now - 86400 }, now)[0]!.severity, "critical");
});

test("groupIssues makes one entry per problem with every page listed", () => {
  const i = analyzeSecurityHeaders({}, { https: false });
  const g = groupIssues([
    { url: "http://a.test/", issues: i },
    { url: "http://a.test/b", issues: i },
  ]);
  const csp = g.find((x) => x.issue.kind === "missing-csp")!;
  assert.deepEqual(csp.pages, ["http://a.test/", "http://a.test/b"]);
  assert.equal(g.length, i.length);
});

test("isLocalHost", () => {
  for (const h of ["localhost", "127.0.0.1", "app.localhost", "[::1]"]) assert.equal(isLocalHost(h), true, h);
  assert.equal(isLocalHost("staging.acme.test"), false);
});
