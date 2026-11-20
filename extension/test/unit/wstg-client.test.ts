import assert from "node:assert/strict";
import { test } from "node:test";
import { benignHtmlMarker, classifySensitiveValue, clientRedirectFlow, cssMarkerInjection, domXssFlow, insecureMessaging, insecureWebSockets, resourceFlow } from "../../src/engine/security/clienthelpers.ts";

test("benign HTML marker is an inert, non-script element carrying data-nsp", () => {
  const m = benignHtmlMarker("abc123");
  assert.match(m, /^<b data-nsp="abc123">/);
  assert.doesNotMatch(m, /<script|onerror|javascript:/i);
});

test("CSS marker injection sets an inert custom property", () => {
  const mk = cssMarkerInjection("x1");
  assert.equal(mk.prop, "--nsp-x1");
  assert.equal(mk.expect, "7");
  assert.match(mk.value, /--nsp-x1:7/);
});

test("DOM-XSS flow: a source reaching an HTML/exec sink", () => {
  assert.deepEqual(domXssFlow("var x = location.hash; el.innerHTML = x;"), { source: "location.hash", sink: ".innerHTML" });
  assert.deepEqual(domXssFlow("document.write(location.search)"), { source: "location.search", sink: "document.write" });
  assert.ok(domXssFlow("onmessage = function(e){ el.innerHTML = e.data; }")); // message handler is a source
  // Safe sink (textContent) is not a flow even with a source present.
  assert.equal(domXssFlow("el.textContent = location.hash"), null);
  assert.equal(domXssFlow("el.innerHTML = 'static'"), null); // no source
});

test("client redirect flow: a source reaching a navigation sink", () => {
  assert.deepEqual(clientRedirectFlow("location.assign(location.hash.slice(1))"), { source: "location.hash", sink: "location.assign()" });
  assert.deepEqual(clientRedirectFlow("location.href = decodeURIComponent(location.search)"), { source: "location.search", sink: "location.href =" });
  assert.equal(clientRedirectFlow("var fixed='/home'; function go(){ location.assign(fixed); }"), null); // no source
});

test("resource flow: a source used to build a loaded resource URL", () => {
  assert.deepEqual(resourceFlow("s.src = location.hash.slice(1)"), { source: "location.hash", sink: "element.src =" });
  assert.deepEqual(resourceFlow("el.setAttribute('href', document.URL)"), { source: "document.URL", sink: "setAttribute('src'|'href')" });
  assert.equal(resourceFlow("link.href = '/style.css'"), null);
});

test("insecure messaging: wildcard send and/or no origin check", () => {
  assert.deepEqual(insecureMessaging("window.addEventListener('message', e => { el.innerHTML = e.data; })"), { wildcardSend: false, noOriginCheck: true });
  assert.deepEqual(insecureMessaging("parent.postMessage('x', '*')"), { wildcardSend: true, noOriginCheck: false });
  // A handler that checks event.origin is safe; a named target origin is safe.
  assert.deepEqual(insecureMessaging("window.addEventListener('message', e => { if (e.origin !== 'https://t') return; }); f.postMessage('x','https://t')"), { wildcardSend: false, noOriginCheck: false });
});

test("insecure WebSockets: only ws:// is flagged, not wss://", () => {
  assert.deepEqual(insecureWebSockets('new WebSocket("ws://a.test/stream")'), ["ws://a.test/stream"]);
  assert.deepEqual(insecureWebSockets('new WebSocket("wss://a.test/stream")'), []);
  assert.deepEqual(insecureWebSockets("no sockets here"), []);
});

test("sensitive value classification (kind only; credentials excluded)", () => {
  assert.equal(classifySensitiveValue("user_email", "ada@example.com"), "an email address");
  assert.equal(classifySensitiveValue("full_name", "Ada Lovelace"), "a person's full name");
  assert.equal(classifySensitiveValue("home_address", "221 Baker Street London"), "a postal address");
  assert.equal(classifySensitiveValue("card", "4111 1111 1111 1111"), "a payment-card-like number");
  assert.equal(classifySensitiveValue("phone", "+1 202 555 0147"), "a phone number");
  // An identifier on its own is not personal data.
  assert.equal(classifySensitiveValue("ref", "ABCDEF0123456789ABCDEF0123456789"), null);
  // False positives seen in real scans: timestamps, dates and UI labels.
  assert.equal(classifySensitiveValue("netras.lastServerContact", "1763475000000"), null);
  assert.equal(classifySensitiveValue("cacheVersion", "1763475012345"), null);
  assert.equal(classifySensitiveValue("updatedAt", "1763475012"), null);
  assert.equal(classifySensitiveValue("since", "2026-11-18T10:00:00Z"), null);
  assert.equal(classifySensitiveValue("counter", "4111111111111111"), "a payment-card-like number");
  assert.equal(classifySensitiveValue("orderRef", "20261118123"), null);
  assert.equal(classifySensitiveValue("userPhone", "9876543210"), "a phone number");
  assert.equal(classifySensitiveValue("lastTab", "Threat Intelligence"), null);
  assert.equal(classifySensitiveValue("displayName", "Ada Lovelace"), "a person's full name");
  // Not sensitive, or a credential handled elsewhere:
  assert.equal(classifySensitiveValue("theme", "dark"), null);
  assert.equal(classifySensitiveValue("cart_count", "3"), null);
  assert.equal(classifySensitiveValue("auth_token", "ABCDEF0123456789ABCDEF0123456789"), null); // credential key -> token-in-storage
  assert.equal(classifySensitiveValue("data", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"), null); // JWT value -> token-in-storage
});
