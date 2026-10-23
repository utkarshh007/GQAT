// WSTG session-management demo defects (v1.2). Deliberately vulnerable but SAFE routes under /wstg/sess/* plus a JSON
// "lab manifest" at /wstg/session.json that the scanner's session tests read. Cookies carry clearly fake ids; nothing
// here touches a real user or a real credential. Traps (safe look-alikes) are listed first in each manifest list and
// documented in session.md — they must NOT be reported. h = { send, page, esc, readBody, PRODUCTS, sessions, ... }.

const MANIFEST = {
  fixation: [
    { pre: "/wstg/sess/g/pre", login: "/wstg/sess/g/login", cookie: "gfsid" }, // TRAP 127: rotates the id at login
    { pre: "/wstg/sess/pre", login: "/wstg/sess/login", cookie: "fsid" },
  ],
  logout: [
    { login: "/wstg/sess/g/login2", account: "/wstg/sess/g/account", logout: "/wstg/sess/g/logout", cookie: "glsid" }, // TRAP 128: invalidates server-side
    { login: "/wstg/sess/login2", account: "/wstg/sess/account", logout: "/wstg/sess/logout", cookie: "lsid" },
  ],
  timeout: [
    { url: "/wstg/sess/shortsession", cookie: "sess" }, // TRAP 129: a short-lived session cookie
    { url: "/wstg/sess/timeout", cookie: "sessionid" },
  ],
  exposed: [
    { url: "/wstg/sess/exposedsafe" }, // TRAP: no session id in any URL
    { url: "/wstg/sess/exposed" },
  ],
  weakid: [
    { url: "/wstg/sess/strong", cookie: "ssid" }, // TRAP: a strong, random id
    { url: "/wstg/sess/weak", cookie: "wsid" },
  ],
  puzzling: [{ reset: "/wstg/sess/reset", area: "/wstg/sess/puzzle-area", cookie: "psid" }],
};

// Server-side "authenticated session" stores (fake ids only). Logout-real deliberately never clears its store.
const authLsid = new Set();
const authGlsid = new Set();
const authPsid = new Set();
let weakCounter = 1000;

const rand = (n = 12) => Array.from({ length: n }, () => Math.floor(Math.random() * 36).toString(36)).join("");
const hex = (n = 40) => Array.from({ length: n }, () => Math.floor(Math.random() * 16).toString(16)).join("");
function cookie(req, name) {
  return new RegExp("(?:^|; )" + name + "=([^;]+)").exec(req.headers.cookie || "")?.[1];
}
const setCookie = (value) => ({ "Set-Cookie": value });

export async function handle(req, res, url, h) {
  const p = url.pathname;
  const html = "text/html; charset=utf-8";
  if (p === "/wstg/session.json") {
    h.send(res, 200, MANIFEST, "application/json");
    return true;
  }

  // ---- Session fixation: the pre-auth id is reused after login (NOT regenerated). ----
  if (p === "/wstg/sess/pre") {
    const extra = cookie(req, "fsid") ? {} : setCookie(`fsid=pre-${rand()}; Path=/; HttpOnly; SameSite=Lax`);
    return (h.send(res, 200, h.page("Welcome · Acme Lab", `<h1>Welcome</h1>\n<p>Browse before signing in.</p>`), html, extra), true);
  }
  if (p === "/wstg/sess/login") {
    const existing = cookie(req, "fsid"); // VULN: keep the pre-auth id instead of issuing a new one
    const sid = existing || `pre-${rand()}`;
    return (h.send(res, 200, h.page("Signed in · Acme Lab", `<h1>Signed in</h1>\n<p>You are now signed in.</p>`), html, setCookie(`fsid=${sid}; Path=/; HttpOnly; SameSite=Lax`)), true);
  }
  // TRAP 127: a good login that rotates the id at the auth boundary.
  if (p === "/wstg/sess/g/pre") {
    const extra = cookie(req, "gfsid") ? {} : setCookie(`gfsid=pre-${rand()}; Path=/; HttpOnly; SameSite=Lax`);
    return (h.send(res, 200, h.page("Welcome · Acme Lab", `<h1>Welcome</h1>\n<p>Browse before signing in.</p>`), html, extra), true);
  }
  if (p === "/wstg/sess/g/login") {
    return (h.send(res, 200, h.page("Signed in · Acme Lab", `<h1>Signed in</h1>\n<p>You are now signed in.</p>`), html, setCookie(`gfsid=rot-${rand()}; Path=/; HttpOnly; SameSite=Lax`)), true);
  }

  // ---- Logout does not invalidate the session server-side: the old id still works afterwards. ----
  if (p === "/wstg/sess/login2") {
    const sid = `s-${rand(16)}`;
    authLsid.add(sid);
    return (h.send(res, 200, h.page("Signed in · Acme Lab", `<h1>Signed in</h1>\n<p>Session started.</p>`), html, setCookie(`lsid=${sid}; Path=/; HttpOnly; SameSite=Lax`)), true);
  }
  if (p === "/wstg/sess/account") {
    const sid = url.searchParams.get("sid") || cookie(req, "lsid");
    return sid && authLsid.has(sid) ? (h.send(res, 200, "signed in", "text/plain; charset=utf-8"), true) : (h.send(res, 401, "not signed in", "text/plain; charset=utf-8"), true);
  }
  if (p === "/wstg/sess/logout") {
    // VULN: clears only the browser cookie; the server-side session (authLsid) is never removed.
    return (h.send(res, 200, h.page("Signed out · Acme Lab", `<h1>Signed out</h1>`), html, setCookie(`lsid=; Path=/; Max-Age=0`)), true);
  }
  // TRAP 128: a good logout that destroys the server-side session.
  if (p === "/wstg/sess/g/login2") {
    const sid = `g-${rand(16)}`;
    authGlsid.add(sid);
    return (h.send(res, 200, h.page("Signed in · Acme Lab", `<h1>Signed in</h1>\n<p>Session started.</p>`), html, setCookie(`glsid=${sid}; Path=/; HttpOnly; SameSite=Lax`)), true);
  }
  if (p === "/wstg/sess/g/account") {
    const sid = url.searchParams.get("sid") || cookie(req, "glsid");
    return sid && authGlsid.has(sid) ? (h.send(res, 200, "signed in", "text/plain; charset=utf-8"), true) : (h.send(res, 401, "not signed in", "text/plain; charset=utf-8"), true);
  }
  if (p === "/wstg/sess/g/logout") {
    const sid = cookie(req, "glsid");
    if (sid) authGlsid.delete(sid); // properly invalidated server-side
    return (h.send(res, 200, h.page("Signed out · Acme Lab", `<h1>Signed out</h1>`), html, setCookie(`glsid=; Path=/; Max-Age=0`)), true);
  }

  // ---- No session timeout: a session cookie with a 400-day Max-Age. The trap uses a short lifetime. ----
  if (p === "/wstg/sess/timeout") {
    return (h.send(res, 200, h.page("Dashboard · Acme Lab", `<h1>Dashboard</h1>\n<p>Signed in for a long time.</p>`), html, setCookie(`sessionid=${rand(24)}; Path=/; Max-Age=34560000; SameSite=Lax`)), true);
  }
  if (p === "/wstg/sess/shortsession") {
    return (h.send(res, 200, h.page("Dashboard · Acme Lab", `<h1>Dashboard</h1>\n<p>Short session.</p>`), html, setCookie(`sess=${rand(24)}; Path=/; Max-Age=600; SameSite=Lax`)), true);
  }

  // ---- Exposed session id: a link carries a jsessionid in the URL. The trap carries only a harmless ref. ----
  if (p === "/wstg/sess/exposed") {
    return (h.send(res, 200, h.page("Resume · Acme Lab", `<h1>Resume your visit</h1>\n<p><a href="/wstg/sess/resume?jsessionid=NSPFAKESESSION1234567890">Continue where you left off</a></p>`), html), true);
  }
  if (p === "/wstg/sess/exposedsafe") {
    return (h.send(res, 200, h.page("Resume · Acme Lab", `<h1>Resume your visit</h1>\n<p><a href="/wstg/sess/resume?ref=home">Continue where you left off</a></p>`), html), true);
  }

  // ---- Weak session id: a short, sequential, numeric id. The trap issues a strong random id. ----
  if (p === "/wstg/sess/weak") {
    const id = String(weakCounter++); // sequential + short + numeric
    return (h.send(res, 200, h.page("Dashboard · Acme Lab", `<h1>Dashboard</h1>`), html, setCookie(`wsid=${id}; Path=/; SameSite=Lax`)), true);
  }
  if (p === "/wstg/sess/strong") {
    return (h.send(res, 200, h.page("Dashboard · Acme Lab", `<h1>Dashboard</h1>`), html, setCookie(`ssid=${hex(40)}; Path=/; HttpOnly; SameSite=Lax`)), true);
  }

  // ---- Session puzzling: a password-reset token is also accepted as an authenticated session. ----
  if (p === "/wstg/sess/reset") {
    const token = url.searchParams.get("token") || "";
    if (token) authPsid.add(token); // VULN: the reset token doubles as a session id
    return (h.send(res, 200, h.page("Reset · Acme Lab", `<h1>Password reset</h1>\n<p>Follow the link in your email to continue.</p>`), html, setCookie(`psid=${token}; Path=/; SameSite=Lax`)), true);
  }
  if (p === "/wstg/sess/puzzle-area") {
    const sid = cookie(req, "psid");
    return sid && authPsid.has(sid) ? (h.send(res, 200, "account area", "text/plain; charset=utf-8"), true) : (h.send(res, 401, "not signed in", "text/plain; charset=utf-8"), true);
  }

  return false;
}
