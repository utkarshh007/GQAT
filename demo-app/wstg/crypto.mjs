// WSTG crypto / transport-area demo defects (v1.2). SAFE routes under /wstg/crypto/* plus a JSON lab manifest at
// /wstg/crypto.json. All secrets are clearly fake; no real cryptography happens (the "token" endpoint just compares
// strings to simulate a padding oracle). Traps are documented in crypto.md and must NOT be reported.
// h = { send, page, esc, readBody, PRODUCTS, sessions, audit, DISCLOSE, PARTNER }.

// A fixed, clearly fake base64 value that looks like a 48-byte (3-block) CBC ciphertext.
const VALID_BLOB = "A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4A1B2C3D4";

const MANIFEST = {
  "cleartext-submission": [{ url: "/wstg/crypto/login" }],
  "cleartext-channel": [{ url: "/wstg/crypto/transmit" }],
  "padding-oracle": [{ url: `/wstg/crypto/token?c=${VALID_BLOB}`, param: "c" }],
};

export async function handle(req, res, url, h) {
  const p = url.pathname;
  const html = "text/html; charset=utf-8";
  if (p === "/wstg/crypto.json") {
    h.send(res, 200, MANIFEST, "application/json");
    return true;
  }

  // ---- Cleartext credential submission: a login form that posts a password to a plain-HTTP address. ----
  if (p === "/wstg/crypto/login") {
    const form = `<form action="http://acme-legacy.test/login" method="post" aria-label="Member sign in">
<label>Email <input name="username" type="email"></label>
<label>Password <input name="password" type="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form>`;
    return (h.send(res, 200, h.page("Member sign in · Acme Lab", `<h1>Member sign in</h1>\n${form}`), html), true);
  }
  // TRAP 83: a secure login form (relative action, served normally) — not a cleartext submission.
  if (p === "/wstg/crypto/securelogin") {
    const form = `<form action="/login" method="post" aria-label="Secure sign in">
<label>Email <input name="username" type="email"></label>
<label>Password <input name="password" type="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form>`;
    return (h.send(res, 200, h.page("Secure sign in · Acme Lab", `<h1>Secure sign in</h1>\n${form}`), html), true);
  }

  // ---- Cleartext channel: a session token submitted over plain HTTP. ----
  if (p === "/wstg/crypto/transmit") {
    const form = `<form action="http://acme-legacy.test/track" method="post" aria-label="Order tracking">
<label>Order number <input name="order" type="text"></label>
<input type="hidden" name="session_token" value="demo-session-not-real">
<button type="submit">Track</button></form>`;
    return (h.send(res, 200, h.page("Order tracking · Acme Lab", `<h1>Order tracking</h1>\n${form}`), html), true);
  }

  // ---- Padding oracle (simulated by string comparison; no real decryption). A one-byte change leaks via the error. ----
  if (p === "/wstg/crypto/token") {
    const c = url.searchParams.get("c") ?? "";
    if (c === VALID_BLOB) {
      return (h.send(res, 200, h.page("Session token · Acme Lab", `<h1>Token accepted</h1>\n<p>Your session token is valid.</p>`), html), true);
    }
    // Same length, differs only in the last character => a tampered block: reveal that the padding is invalid.
    if (c.length === VALID_BLOB.length && c.slice(0, -1) === VALID_BLOB.slice(0, -1)) {
      return (h.send(res, 400, h.page("Session token · Acme Lab", `<h1>Token rejected</h1>\n<p>Padding is invalid (bad block).</p>`), html), true);
    }
    return (h.send(res, 400, h.page("Session token · Acme Lab", `<h1>Token rejected</h1>\n<p>Decryption failed.</p>`), html), true);
  }

  return false;
}
