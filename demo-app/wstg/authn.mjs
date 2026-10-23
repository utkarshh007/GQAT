// WSTG authentication demo defects (v1.2). Deliberately weak but SAFE routes under /wstg/authn/* plus a JSON "lab
// manifest" at /wstg/authn.json the scanner's authn tests read. Everything is clearly fake: no real user, no real
// credential. The only "passwords" accepted are well-known demo defaults (admin/admin). Traps (safe look-alikes) are
// listed first in each manifest list and documented in authn.md — they must NOT be reported.
// h = { send, page, esc, readBody, PRODUCTS, sessions, audit, DISCLOSE, PARTNER }.

const MANIFEST = {
  default: [
    { login: "/wstg/authn/hardsignin" }, // TRAP 130: rejects every default credential
    { login: "/wstg/authn/signin" },
  ],
  lockout: [
    { login: "/wstg/authn/glockcheck" }, // TRAP 131: locks after a few failures
    { login: "/wstg/authn/lockcheck" },
  ],
  bypass: [
    { url: "/wstg/authn/guarded" }, // TRAP 132: redirects to sign-in without a session
    { url: "/wstg/authn/private" },
  ],
  enum: [
    { url: "/wstg/authn/grecover", user: "admin" }, // TRAP 133: identical message for any username
    { url: "/wstg/authn/recover", user: "admin" },
  ],
  remember: [{ url: "/wstg/authn/remember", cookie: "remember" }],
  cache: [{ url: "/wstg/authn/statement" }],
  pwpolicy: [{ change: "/wstg/authn/changepw" }],
  secq: [{ url: "/wstg/authn/reset-questions" }],
  reset: [{ url: "/wstg/authn/forgot" }],
  altchannel: [{ url: "/wstg/authn/mobile-api" }],
};

const KNOWN_USERS = new Set(["admin", "demo", "ada", "root"]);
const b64 = (s) => Buffer.from(s).toString("base64");
let lockFails = 0; // process-wide counter for the "good" lockout trap

function loginPage(h, title, action) {
  return h.page(
    `${title} · Acme Lab`,
    `<h1>${h.esc(title)}</h1>\n<form method="post" action="${action}"><label>Username <input name="username"></label><label>Password <input type="password" name="password" autocomplete="current-password"></label><button type="submit">Sign in</button></form>`,
  );
}

export async function handle(req, res, url, h) {
  const p = url.pathname;
  const html = "text/html; charset=utf-8";
  if (p === "/wstg/authn.json") {
    h.send(res, 200, MANIFEST, "application/json");
    return true;
  }

  // ---- Default credentials: admin/admin works. The trap rejects every default. ----
  if (p === "/wstg/authn/signin" || p === "/wstg/authn/hardsignin") {
    if (req.method !== "POST") return (h.send(res, 200, loginPage(h, "Sign in", p), html), true);
    const b = await h.readBody(req);
    const ok = p === "/wstg/authn/signin" && b && b.username === "admin" && b.password === "admin";
    if (ok) return (h.send(res, 200, { ok: true, marker: "NSP-AUTH-OK" }, "application/json", { "Set-Cookie": `asid=ok-${Math.random().toString(36).slice(2, 10)}; Path=/; HttpOnly; SameSite=Lax` }), true);
    return (h.send(res, 401, { ok: false, error: "Wrong username or password." }), true);
  }

  // ---- Weak lockout: the real endpoint never throttles; the trap locks after 3 failures. ----
  if (p === "/wstg/authn/lockcheck") {
    if (req.method !== "POST") return (h.send(res, 200, loginPage(h, "Sign in", p), html), true);
    return (h.send(res, 401, { ok: false, error: "Wrong password.", attemptsRemaining: "unlimited" }), true); // VULN: no lockout, no throttle, no CAPTCHA
  }
  if (p === "/wstg/authn/glockcheck") {
    if (req.method !== "POST") return (h.send(res, 200, loginPage(h, "Sign in", p), html), true);
    lockFails++;
    if (lockFails > 3) return (h.send(res, 429, { ok: false, error: "Too many attempts — account temporarily locked." }), true);
    return (h.send(res, 401, { ok: false, error: "Wrong password." }), true);
  }

  // ---- Forced browsing to a post-login page: /private serves protected content with no session. ----
  if (p === "/wstg/authn/private") {
    // VULN: returns protected content even with no cookie.
    return (h.send(res, 200, h.page("Account area · Acme Lab", `<h1>Account area</h1>\n<p>NSP-PRIVATE Welcome back. Your saved cards and address are below.</p>`), html), true);
  }
  if (p === "/wstg/authn/guarded") {
    const asid = /(?:^|; )asid=/.test(req.headers.cookie || "");
    if (!asid) {
      res.writeHead(302, { Location: "/wstg/authn/signin", "Cache-Control": "no-store", ...h.DISCLOSE });
      return (res.end(), true);
    }
    return (h.send(res, 200, h.page("Guarded area · Acme Lab", `<h1>Guarded area</h1>\n<p>Protected content.</p>`), html), true);
  }

  // ---- Username enumeration: /recover reveals whether the account exists; /grecover is generic. ----
  if (p === "/wstg/authn/recover") {
    const user = (url.searchParams.get("user") || "").toLowerCase();
    if (KNOWN_USERS.has(user)) return (h.send(res, 200, h.page("Recover · Acme Lab", `<h1>Account recovery</h1>\n<p>An account for ${h.esc(user)} exists. We have emailed a reset link.</p>`), html), true);
    return (h.send(res, 404, h.page("Recover · Acme Lab", `<h1>Account recovery</h1>\n<p>No account found for ${h.esc(user)}.</p>`), html), true);
  }
  if (p === "/wstg/authn/grecover") {
    return (h.send(res, 200, h.page("Recover · Acme Lab", `<h1>Account recovery</h1>\n<p>If that account exists, we have emailed a reset link.</p>`), html), true);
  }

  // ---- Remember-me: a long-lived, script-readable (no HttpOnly) cookie holding reversible account data. ----
  if (p === "/wstg/authn/remember") {
    const token = b64("admin:member"); // reversible, not a random token
    return (h.send(res, 200, h.page("Signed in · Acme Lab", `<h1>Signed in</h1>\n<p>You asked to be remembered on this device.</p>`), html, { "Set-Cookie": `remember=${token}; Path=/; Max-Age=31536000; SameSite=Lax` }), true);
  }

  // ---- Sensitive page served cacheable (overrides the default no-store). ----
  if (p === "/wstg/authn/statement") {
    return (h.send(res, 200, h.page("Statement · Acme Lab", `<h1>Account statement</h1>\n<p>NSP-STATEMENT Balance: 1,240.00. Card ending 4242.</p>`), html, { "Cache-Control": "public, max-age=600" }), true);
  }

  // ---- Weak password policy: the change-password endpoint accepts "123". ----
  if (p === "/wstg/authn/changepw") {
    if (req.method !== "POST") return (h.send(res, 200, h.page("Change password · Acme Lab", `<h1>Change password</h1>\n<form method="post" action="${p}"><label>New password <input type="password" name="new" autocomplete="new-password"></label><button>Save</button></form>`), html), true);
    const b = await h.readBody(req);
    const np = String((b && b.new) || "");
    // VULN: accepts a trivially weak password with no complexity/length rule and no current password.
    return (h.send(res, 200, { ok: true, marker: "NSP-PWCHANGED", note: `accepted a ${np.length}-character password` }), true);
  }

  // ---- Weak security questions on a reset page. ----
  if (p === "/wstg/authn/reset-questions") {
    return (
      h.send(
        res,
        200,
        h.page(
          "Security questions · Acme Lab",
          `<h1>Answer your security questions</h1>\n<form method="get" action="/wstg/authn/reset-questions"><label>What is your favourite colour? <input name="q1"></label><label>What is your pet's name? <input name="q2"></label><button>Continue</button></form>`,
        ),
        html,
      ),
      true
    );
  }

  // ---- Insecure password reset: reveals account existence, short numeric token in the URL, no current password. ----
  if (p === "/wstg/authn/forgot") {
    const user = (url.searchParams.get("user") || "admin").toLowerCase();
    const token = "483921"; // short, numeric, predictable
    return (
      h.send(
        res,
        200,
        h.page("Forgot password · Acme Lab", `<h1>Reset your password</h1>\n<p>An account for ${h.esc(user)} exists. <a href="/wstg/authn/forgot?token=${token}">Open your reset link</a> — no current password is required.</p>`),
        html,
      ),
      true
    );
  }

  // ---- Alternative channel with weaker auth: a legacy mobile login over GET, no CSRF, no lockout. ----
  if (p === "/wstg/authn/mobile-api") {
    return (h.send(res, 200, { api: "legacy-mobile-login", marker: "NSP-ALT-CHANNEL", protections: { csrf: false, lockout: false, method: "GET" }, note: "Credentials accepted via GET query; no CSRF token and no lockout." }), true);
  }

  return false;
}
