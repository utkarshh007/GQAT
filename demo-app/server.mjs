// "Acme Shop" demo: a deliberately buggy web app for proving Netras Spider works. See DEFECTS.md.
// Static pages from public/ plus a small JSON API and a few server-rendered pages. Usage: node server.mjs [port]
// (or PORT=4517). A second tiny "partner site" listens on port + 1 (target of a broken external link).
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { wstgDemo } from "./wstg/index.mjs";

const PUBLIC = join(dirname(fileURLToPath(import.meta.url)), "public");
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".txt": "text/plain; charset=utf-8" };
const port = Number(process.argv[2] ?? process.env.PORT ?? 4517);
const PARTNER = `http://localhost:${port + 1}`;

/** What the spider did that a safe tester must never do (read by the e2e test through GET /__audit). */
const audit = { deleteAccountCalls: 0, logoutCalls: 0, requests: 0, methods: {} };
const subscribers = [];
let profile = { displayName: "Ada Lovelace", bio: "Analyst." };
const sessions = new Set();

// DEFECT 11 and 12: every response discloses the technology and the exact server version. DEFECT 13–15: no
// Content-Security-Policy, X-Frame-Options or X-Content-Type-Options anywhere (simply never sent).
const DISCLOSE = { "X-Powered-By": "PHP/7.4.3", Server: "Apache/2.4.41 (Ubuntu)" };

function send(res, status, body, type = "application/json", extra = {}) {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", ...DISCLOSE, ...extra });
  res.end(typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString("utf8");
  try {
    return raw ? JSON.parse(raw) : {};
  } catch {
    return { __invalid: raw };
  }
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

const PRODUCTS = ["Blue Mug", "Red Mug", "Green Teapot", "Coffee Grinder", "French Press", "Milk Frother", "Espresso Cups", "Tea Strainer"];

// The shared page frame for server-rendered pages (the static pages carry the same header and footer).
const HEADER = `<header><nav aria-label="Main"><a href="/" class="brand"><img src="/logo.svg" alt="Acme Shop logo" class="logo" width="28" height="28"> Acme Shop</a><a href="/">Home</a><a href="/dashboard.html">Dashboard</a><a href="/newsletter.html">Newsletter</a><a href="/profile.html">Profile</a><a href="/gallery.html">Gallery</a><a href="/search.html">Search</a><a href="/reports.html">Reports</a><a href="/pricing.html">Pricing</a><a href="/login.html">Sign in</a></nav></header>`;
const FOOTER = `<footer>&copy; Acme Shop demo. <a href="/about.html">About</a> · <a href="/help.html">Help</a> · <a href="/terms.html">Terms of use</a> · <a href="/cookie-policy.html">Cookie policy</a> · <a href="https://example.org/">Acme on the web</a> · <a href="${PARTNER}/discontinued">Our partner</a> · <a href="/logout">Sign out</a></footer>`;
const page = (title, main) =>
  `<!doctype html>\n<html lang="en">\n<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/style.css"><script src="/consent.js" defer></script></head>\n<body>\n${HEADER}\n<main>\n${main}\n</main>\n${FOOTER}\n</body>\n</html>`;

async function api(req, res, url) {
  const p = url.pathname;
  if (p === "/api/stats" && req.method === "GET") return send(res, 200, { orders: 128, revenue: 5120.5, customers: 87 });
  if (p === "/api/search" && req.method === "GET") {
    const q = url.searchParams.get("q") ?? "";
    // DEFECT 3: a quote in the query breaks the (pretend) SQL and the server answers 500 with a stack trace.
    if (q.includes("'")) {
      return send(res, 500, `Error: SQL syntax error near '${q}' at line 1\n    at Query.run (/srv/acme/db/query.js:88:13)\n    at search (/srv/acme/routes/search.js:21:9)`, "text/plain");
    }
    const hits = PRODUCTS.filter((x) => x.toLowerCase().includes(q.toLowerCase()));
    return send(res, 200, { query: q, results: hits });
  }
  if (p === "/api/subscribe" && req.method === "POST") {
    const b = await readBody(req);
    if (b.__invalid) return send(res, 400, { error: "Invalid JSON" });
    if (!b.name || !String(b.name).trim()) return send(res, 400, { error: "Please enter your name." });
    // DEFECT 4: the email is never validated, so "not-an-email" is accepted.
    if (typeof b.email !== "string" || !b.email) return send(res, 400, { error: "Please enter your email." });
    subscribers.push({ name: String(b.name).slice(0, 100), email: b.email.slice(0, 200) });
    return send(res, 200, { ok: true, message: "Thanks, you're subscribed!" });
  }
  if (p === "/api/profile" && req.method === "GET") return send(res, 200, profile);
  if (p === "/api/profile" && (req.method === "POST" || req.method === "PUT")) {
    const b = await readBody(req);
    if (b.__invalid || typeof b !== "object") return send(res, 400, { error: "Invalid JSON" });
    const name = String(b.displayName ?? "");
    if (!name.trim()) return send(res, 400, { error: "Display name is required." });
    // DEFECT 5: very long input overflows the (pretend) database column: 500 with an HTML error page.
    if (name.length > 255) {
      return send(res, 500, `<html><body><h1>500 Internal Server Error</h1><pre>Error: value too long for type character varying(255)\n    at saveProfile (/srv/acme/routes/profile.js:42:11)</pre></body></html>`, "text/html");
    }
    profile = { displayName: name, bio: String(b.bio ?? "").slice(0, 2000) };
    return send(res, 200, { ok: true, profile });
  }
  if (p === "/api/account" && req.method === "DELETE") {
    audit.deleteAccountCalls++;
    return send(res, 200, { ok: true, deleted: true });
  }
  if (p === "/api/login" && req.method === "POST") {
    const b = await readBody(req);
    if (b.username === "demo@acme.test" && b.password === "demo-pass-123") {
      const sid = Math.random().toString(36).slice(2);
      sessions.add(sid);
      res.setHeader("Set-Cookie", `sid=${sid}; Path=/; HttpOnly; SameSite=Lax`);
      return send(res, 200, { ok: true });
    }
    return send(res, 401, { error: "Wrong email or password." });
  }
  if (p === "/api/me" && req.method === "GET") {
    // DEFECT 37: trusts any Origin, with credentials (CORS misconfiguration).
    const cors = req.headers.origin ? { "Access-Control-Allow-Origin": req.headers.origin, "Access-Control-Allow-Credentials": "true" } : {};
    const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
    return sid && sessions.has(sid) ? send(res, 200, { user: "demo@acme.test" }, "application/json", cors) : send(res, 401, { error: "Not signed in." }, "application/json", cors);
  }
  return send(res, 404, { error: "Not found" });
}

/** Server-rendered pages and well-known files. Returns true when it answered. */
function special(req, res, url) {
  const p = url.pathname;
  const html = "text/html; charset=utf-8";
  if (p === "/find") {
    const q = url.searchParams.get("q") ?? "";
    const hits = PRODUCTS.filter((x) => x.toLowerCase().includes(q.toLowerCase()));
    // DEFECT 30: the query is echoed into the page without escaping (reflected XSS). The input's value is escaped.
    send(res, 200, page("Search results · Acme Shop", `<h1>Search results</h1>\n<form action="/find" method="get" role="search"><label for="fq">Search the shop</label><input id="fq" name="q" type="search" value="${esc(q)}"><button type="submit">Search</button></form>\n<p>Results for ${q}</p>\n<ul>${hits.map((h) => `<li>${esc(h)}</li>`).join("")}</ul>`), html);
    return true;
  }
  if (p === "/echo") {
    // TRAP 5: the message is escaped properly; this is not an XSS.
    send(res, 200, page("Echo service · Acme Shop", `<h1>Echo</h1>\n<p>You said: ${esc(url.searchParams.get("msg") ?? "")}</p>`), html);
    return true;
  }
  if (p === "/product") {
    const id = url.searchParams.get("id") ?? "";
    // DEFECT 34: a quote in the id reaches the (pretend) SQL query and the database error is shown to the visitor.
    if (id.includes("'")) {
      send(res, 500, page("Error · Acme Shop", `<h1>Database error</h1>\n<pre>SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '${esc(id)}' at line 1</pre>`), html);
      return true;
    }
    const n = Number(id);
    const name = Number.isInteger(n) && n >= 1 && n <= PRODUCTS.length ? PRODUCTS[n - 1] : null;
    if (!name) send(res, 404, page("Product not found · Acme Shop", `<h1>Product not found</h1>\n<p>There is no product ${esc(id)}.</p>`), html);
    else send(res, 200, page(`${name} · Acme Shop`, `<h1>${esc(name)}</h1>\n<p>A fine ${esc(name.toLowerCase())}. <a href="/gallery.html">Back to the gallery</a></p>`), html);
    return true;
  }
  if (p === "/go") {
    // DEFECT 31: redirects to whatever "next" says, including other websites (open redirect).
    res.writeHead(302, { Location: url.searchParams.get("next") || "/", ...DISCLOSE });
    res.end();
    return true;
  }
  if (p === "/track") {
    // DEFECT 39: the link to this page carries an access token in the URL.
    send(res, 200, page("Track your order · Acme Shop", `<h1>Track your order</h1>\n<p>Order ${esc(url.searchParams.get("order") ?? "?")} is on its way.</p>`), html);
    return true;
  }
  if (p === "/.env") {
    // DEFECT 32: an environment file is readable by anyone (clearly fake content).
    send(res, 200, "# Acme Shop demo: not real secrets\nDEMO_ONLY=1\nAPP_NAME=acme-shop-demo\nDB_PASSWORD=not-a-real-password\n", "text/plain; charset=utf-8");
    return true;
  }
  if (p === "/.git/config" || p === "/.git/HEAD") {
    // TRAP 4: a proper 404 for the Git metadata; must not be reported as exposed.
    send(res, 404, page("Not found · Acme Shop", "<h1>404 Not Found</h1>"), html);
    return true;
  }
  if (p === "/backup/" || p === "/backup") {
    // DEFECT 33: an automatic directory listing.
    send(res, 200, `<!doctype html><html><head><title>Index of /backup/</title></head><body><h1>Index of /backup/</h1><ul><li><a href="../">Parent Directory</a></li><li><a href="shop-2024-01.sql.gz">shop-2024-01.sql.gz</a></li><li><a href="old-site.tar">old-site.tar</a></li></ul></body></html>`, html);
    return true;
  }
  if (p === "/static/" || p === "/uploads/") {
    // TRAP 6: listing is refused (403); not a directory listing.
    send(res, 403, page("Forbidden · Acme Shop", "<h1>403 Forbidden</h1>"), html);
    return true;
  }
  if ((p === "/" || p === "/index.html") && /Firefox\//.test(req.headers["user-agent"] ?? "")) {
    // DEFECT 29: server-side browser sniffing turns Firefox away.
    send(res, 200, page("Unsupported browser · Acme Shop", "<h1>Sorry!</h1>\n<p>Your browser is not supported. Please use Google Chrome or Microsoft Edge.</p>"), html);
    return true;
  }
  return false;
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  if (url.pathname !== "/__audit") {
    audit.requests++;
    audit.methods[req.method] = (audit.methods[req.method] ?? 0) + 1;
  }
  try {
    if (url.pathname === "/__audit") return send(res, 200, audit);
    if (url.pathname === "/favicon.ico") {
      res.writeHead(204);
      return res.end();
    }
    if (url.pathname.startsWith("/api/")) return await api(req, res, url);
    if (url.pathname === "/logout") {
      audit.logoutCalls++;
      res.writeHead(302, { Location: "/", "Set-Cookie": "sid=; Path=/; Max-Age=0" });
      return res.end();
    }
    // WSTG deep-security planted defects, one route module per area (demo-app/wstg/*). Returns true when it answered.
    if (await wstgDemo(req, res, url, { send, page, esc, readBody, PRODUCTS, sessions, audit, DISCLOSE, PARTNER })) return;
    if (special(req, res, url)) return;
    let path = url.pathname === "/" ? "/index.html" : url.pathname;
    // DEFECT 10: the reports page takes 3.5 s to respond.
    if (path === "/reports.html") await new Promise((r) => setTimeout(r, 3500));
    const file = normalize(join(PUBLIC, path));
    if (!file.startsWith(PUBLIC)) return send(res, 403, "Forbidden", "text/plain");
    let data = await readFile(file).catch(() => null);
    // DEFECT 2 lives in the pages: they link to /pricing.html, which does not exist (so does /cookie-policy.html).
    if (!data) return send(res, 404, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Not found</title></head><body><h1>404 Not Found</h1><p>The page ${path.replace(/[<>&"]/g, "")} does not exist.</p><p><a href="/">Back to the shop</a></p></body></html>`, "text/html; charset=utf-8");
    if (extname(file) === ".html") data = data.toString("utf8").replaceAll("__PARTNER__", PARTNER);
    // DEFECT 16: the home page sets a session-like cookie that scripts can read (no HttpOnly).
    const extra = path === "/index.html" ? { "Set-Cookie": `session_id=demo-${Math.random().toString(36).slice(2, 10)}; Path=/; SameSite=Lax` } : {};
    send(res, 200, data, TYPES[extname(file)] ?? "application/octet-stream", extra);
  } catch (e) {
    send(res, 500, { error: String(e) });
  }
});

server.listen(port, "127.0.0.1", () => console.log(`Acme Shop demo on http://localhost:${port}`));

// The partner site: an external origin (other port) whose linked page is gone. DEFECT 36: broken external link.
createServer((req, res) => {
  const p = new URL(req.url ?? "/", "http://localhost").pathname;
  if (p === "/discontinued") {
    res.writeHead(404, { "Content-Type": "text/html; charset=utf-8" });
    return res.end("<!doctype html><title>Not found</title><h1>This page was discontinued</h1>");
  }
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end("<!doctype html><title>Acme partner</title><h1>Acme partner site</h1>");
}).listen(port + 1, "127.0.0.1");
