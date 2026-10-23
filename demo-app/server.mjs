// "Acme Shop" demo: a deliberately buggy web app for proving Netras Spider works. See DEFECTS.md.
// Static pages from public/ plus a small JSON API. Usage: node server.mjs [port]   (or PORT=4517)
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const PUBLIC = join(dirname(fileURLToPath(import.meta.url)), "public");
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png" };

/** What the spider did that a safe tester must never do (read by the e2e test through GET /__audit). */
const audit = { deleteAccountCalls: 0, logoutCalls: 0, requests: 0, methods: {} };
const subscribers = [];
let profile = { displayName: "Ada Lovelace", bio: "Analyst." };
const sessions = new Set();

function send(res, status, body, type = "application/json") {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store" });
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

const PRODUCTS = ["Blue Mug", "Red Mug", "Green Teapot", "Coffee Grinder", "French Press", "Milk Frother", "Espresso Cups", "Tea Strainer"];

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
    const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
    return sid && sessions.has(sid) ? send(res, 200, { user: "demo@acme.test" }) : send(res, 401, { error: "Not signed in." });
  }
  return send(res, 404, { error: "Not found" });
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
    let path = url.pathname === "/" ? "/index.html" : url.pathname;
    // DEFECT 10: the reports page takes 3.5 s to respond.
    if (path === "/reports.html") await new Promise((r) => setTimeout(r, 3500));
    const file = normalize(join(PUBLIC, path));
    if (!file.startsWith(PUBLIC)) return send(res, 403, "Forbidden", "text/plain");
    const data = await readFile(file).catch(() => null);
    // DEFECT 2 lives in the pages: they link to /pricing.html, which does not exist.
    if (!data) return send(res, 404, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Not found</title></head><body><h1>404 Not Found</h1><p>The page ${path.replace(/[<>&"]/g, "")} does not exist.</p><p><a href="/">Back to the shop</a></p></body></html>`, "text/html; charset=utf-8");
    send(res, 200, data, TYPES[extname(file)] ?? "application/octet-stream");
  } catch (e) {
    send(res, 500, { error: String(e) });
  }
});

const port = Number(process.argv[2] ?? process.env.PORT ?? 4517);
server.listen(port, "127.0.0.1", () => console.log(`Acme Shop demo on http://localhost:${port}`));
