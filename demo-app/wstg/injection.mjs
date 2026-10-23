// WSTG injection-area demo defects (v1.2). Deliberately vulnerable but SAFE routes under /wstg/inj/* plus a JSON
// "lab manifest" at /wstg/injection.json that the scanner's injection tests read to discover these endpoints (no shop
// page needs to link them). All data is clearly fake; nothing here runs a real OS command, reads a real file, or
// performs real request smuggling. Traps (safe look-alikes) are listed in injection.md and must NOT be reported.
// h = { send, page, esc, readBody, PRODUCTS, sessions, audit, DISCLOSE, PARTNER }.

const ACCOUNTS = [
  { user: "demo", name: "Demo User", role: "member" },
  { user: "ada", name: "Ada Lovelace", role: "member" },
  { user: "root", name: "Site Admin", role: "admin" },
];

// The lab manifest: planted endpoints by technique. Traps are listed first where a test iterates, so the scanner must
// reject the trap before reaching the real defect.
const MANIFEST = {
  sql: [
    { url: "/wstg/inj/search?term=mug", param: "term" }, // TRAP 60: literal search, boolean payloads give the same result
    { url: "/wstg/inj/items?id=1", param: "id" },
  ],
  nosql: [{ url: "/wstg/inj/account?user=demo", param: "user" }],
  command: [{ url: "/wstg/inj/ping?host=127.0.0.1", param: "host" }],
  file: [{ url: "/wstg/inj/download?file=welcome.txt", param: "file" }],
  ssrf: [
    { url: "/wstg/inj/safefetch?url=home", param: "url" }, // TRAP 61: allow-listed fetcher, refuses the marker
    { url: "/wstg/inj/fetch?url=home", param: "url" },
  ],
  ldap: [{ url: "/wstg/inj/dir?user=admin", param: "user" }],
  xpath: [{ url: "/wstg/inj/xpath?q=book", param: "q" }],
  orm: [{ url: "/wstg/inj/orm?sort=name", param: "sort" }],
  ssi: [
    { url: "/wstg/inj/echo-ssi?name=guest", param: "name" }, // TRAP 62: escapes the directive, so it is not evaluated
    { url: "/wstg/inj/ssi?name=guest", param: "name" },
  ],
  crlf: [{ url: "/wstg/inj/setlang?lang=en", param: "lang" }],
  hpp: [{ url: "/wstg/inj/hpp?color=red", param: "color" }],
  xml: [{ url: "/wstg/inj/xml", param: "" }],
};

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

function list(h, title, items) {
  return h.page(`${title} · Acme Lab`, `<h1>${h.esc(title)}</h1>\n<ul>${items.map((x) => `<li>${h.esc(x)}</li>`).join("")}</ul>`);
}

export async function handle(req, res, url, h) {
  const p = url.pathname;
  const html = "text/html; charset=utf-8";
  if (p === "/wstg/injection.json") {
    h.send(res, 200, MANIFEST, "application/json");
    return true;
  }

  // ---- SQL injection (boolean-based blind). A true condition returns all products, a false one returns none. ----
  if (p === "/wstg/inj/items") {
    const id = url.searchParams.get("id") ?? "";
    if (/OR\s+'1'='1|OR\s+1=1/i.test(id)) return (h.send(res, 200, list(h, "Products", h.PRODUCTS), html), true);
    if (/AND\s+'1'='2|AND\s+1=2/i.test(id)) return (h.send(res, 200, list(h, "Products", []), html), true);
    const n = Number(id);
    const name = Number.isInteger(n) && n >= 1 && n <= h.PRODUCTS.length ? [h.PRODUCTS[n - 1]] : [];
    return (h.send(res, 200, list(h, "Products", name), html), true);
  }
  // TRAP 60: a literal string search — boolean SQL payloads do not change the (empty) result, so no SQLi.
  if (p === "/wstg/inj/search") {
    const term = url.searchParams.get("term") ?? "";
    const hits = h.PRODUCTS.filter((x) => x.toLowerCase().includes(term.toLowerCase()));
    return (h.send(res, 200, list(h, "Search", hits), html), true);
  }

  // ---- NoSQL injection (operator bypass). A "user[$ne]" operator key returns every account. ----
  if (p === "/wstg/inj/account") {
    const neKey = [...url.searchParams.keys()].some((k) => /\[\$(ne|gt|gte|lt|regex)\]$/.test(k));
    if (neKey) return (h.send(res, 200, list(h, "Accounts", ACCOUNTS.map((a) => `${a.user} — ${a.name} (${a.role})`)), html), true);
    const user = url.searchParams.get("user") ?? "";
    const a = ACCOUNTS.find((x) => x.user === user);
    return (h.send(res, 200, list(h, "Account", a ? [`${a.user} — ${a.name} (${a.role})`] : []), html), true);
  }

  // ---- OS command injection (timing). A shell metacharacter / sleep token adds a measurable, benign delay. ----
  if (p === "/wstg/inj/ping") {
    const host = url.searchParams.get("host") ?? "";
    if (/[;&|`$]|sleep/i.test(host)) await delay(900); // benign simulated delay; no command is ever run
    return (h.send(res, 200, h.page("Ping · Acme Lab", `<h1>Ping</h1>\n<pre>PING ${h.esc(host)}: 1 packet transmitted</pre>`), html), true);
  }

  // ---- File inclusion (LFI). A traversal path to /etc/passwd returns clearly fake password-file lines. ----
  if (p === "/wstg/inj/download") {
    const file = url.searchParams.get("file") ?? "";
    if (file.includes("../") && /etc\/passwd/.test(file)) {
      // Clearly fake, not real system contents.
      return (h.send(res, 200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nacme:x:1000:1000:Acme Demo:/home/acme:/bin/bash\n", "text/plain; charset=utf-8"), true);
    }
    return (h.send(res, 200, "Welcome to the Acme document service. This is a demo file.\n", "text/plain; charset=utf-8"), true);
  }

  // ---- SSRF. The server fetches whatever loopback URL it is given; the marker endpoint proves the fetch happened. ----
  if (p === "/wstg/inj/ssrf-marker") {
    return (h.send(res, 200, "NSP-SSRF-REACHED: internal marker reached by the server\n", "text/plain; charset=utf-8"), true);
  }
  if (p === "/wstg/inj/fetch") {
    const target = resolveFetch(url.searchParams.get("url") ?? "", url);
    let body = "Nothing fetched.";
    if (target && isLoopback(target) && typeof fetch === "function") {
      try {
        const r = await fetch(target, { redirect: "manual" });
        body = (await r.text()).slice(0, 500);
      } catch (e) {
        body = "fetch error: " + String(e).slice(0, 120);
      }
    }
    return (h.send(res, 200, h.page("Fetch · Acme Lab", `<h1>Server fetch</h1>\n<pre>${h.esc(body)}</pre>`), html), true);
  }
  // TRAP 61: an allow-listed fetcher; it only reaches a fixed page and never the marker, so no SSRF.
  if (p === "/wstg/inj/safefetch") {
    return (h.send(res, 200, h.page("Safe fetch · Acme Lab", `<h1>Safe fetch</h1>\n<pre>Only the approved home page may be fetched.</pre>`), html), true);
  }

  // ---- LDAP injection (error disclosure). Metacharacters surface a directory error. ----
  if (p === "/wstg/inj/dir") {
    const user = url.searchParams.get("user") ?? "";
    if (/[*()\\|]/.test(user)) {
      return (h.send(res, 200, h.page("Directory · Acme Lab", `<h1>Directory lookup</h1>\n<pre>javax.naming.PartialResultException: Unprocessed Continuation Reference(s); remaining name ''\nLDAP: error code 32 - No Such Object; bad search filter</pre>`), html), true);
    }
    return (h.send(res, 200, h.page("Directory · Acme Lab", `<h1>Directory lookup</h1>\n<p>User ${h.esc(user)} found.</p>`), html), true);
  }

  // ---- XPath injection (error disclosure). A quote breaks the XPath query. ----
  if (p === "/wstg/inj/xpath") {
    const q = url.searchParams.get("q") ?? "";
    if (q.includes("'")) {
      return (h.send(res, 200, h.page("Catalogue · Acme Lab", `<h1>Catalogue search</h1>\n<pre>org.jaxen.XPathSyntaxException: //book[title='${h.esc(q)}']: Expected token but got end of input</pre>`), html), true);
    }
    return (h.send(res, 200, h.page("Catalogue · Acme Lab", `<h1>Catalogue search</h1>\n<p>No books match ${h.esc(q)}.</p>`), html), true);
  }

  // ---- ORM injection (ORM-specific error). A quote/brace leaks a Sequelize error. ----
  if (p === "/wstg/inj/orm") {
    const sort = url.searchParams.get("sort") ?? "";
    if (/['")]/.test(sort)) {
      return (h.send(res, 200, h.page("Report · Acme Lab", `<h1>Sorted report</h1>\n<pre>SequelizeDatabaseError: syntax error at or near "${h.esc(sort)}"\n    at Query.formatError (/srv/acme/node_modules/sequelize/lib/dialects/postgres/query.js:366:16)</pre>`), html), true);
    }
    return (h.send(res, 200, list(h, "Sorted report", [...h.PRODUCTS].sort()), html), true);
  }

  // ---- SSI injection. The inert #echo directive is evaluated (replaced) instead of shown as text. ----
  if (p === "/wstg/inj/ssi") {
    const name = url.searchParams.get("name") ?? "";
    const rendered = name.replace(/<!--#echo\s+var="NSP_SSI"\s*-->/g, "NSP-SSI-EVALUATED");
    return (h.send(res, 200, h.page("Greeting · Acme Lab", `<h1>Greeting</h1>\n<p>Hello, ${rendered}</p>`), html), true);
  }
  // TRAP 62: escapes the directive, so it is shown literally and never evaluated.
  if (p === "/wstg/inj/echo-ssi") {
    const name = url.searchParams.get("name") ?? "";
    return (h.send(res, 200, h.page("Greeting · Acme Lab", `<h1>Greeting</h1>\n<p>Hello, ${h.esc(name)}</p>`), html), true);
  }

  // ---- HTTP response splitting (CRLF). A line break in the parameter writes a new response header. ----
  if (p === "/wstg/inj/setlang") {
    const lang = url.searchParams.get("lang") ?? ""; // node decodes %0d%0a to CR LF
    const m = /[\r\n]+([A-Za-z0-9-]+):\s*([^\r\n]+)/.exec(lang);
    if (m) {
      try {
        res.setHeader(m[1], m[2]);
      } catch {
        /* node rejects truly malformed names; the marker header is valid */
      }
    }
    return (h.send(res, 200, h.page("Language · Acme Lab", `<h1>Language</h1>\n<p>Language preference saved.</p>`), html), true);
  }

  // ---- HTTP parameter pollution. Duplicate parameters are handled inconsistently (both values reflected). ----
  if (p === "/wstg/inj/hpp") {
    const colors = url.searchParams.getAll("color");
    const chosen = colors.length > 1 ? `first="${colors[0]}" but theme uses last="${colors[colors.length - 1]}"` : (colors[0] ?? "");
    return (h.send(res, 200, h.page("Theme · Acme Lab", `<h1>Theme</h1>\n<p>Colour: ${h.esc(chosen)}</p>`), html), true);
  }

  // ---- XXE / XML injection. The XML parser expands internal entities; mismatched tags trigger a structure error. ----
  if (p === "/wstg/inj/xml") {
    if (req.method === "POST") {
      const b = await h.readBody(req);
      const raw = typeof b === "object" && b.__invalid ? b.__invalid : typeof b === "string" ? b : JSON.stringify(b);
      if (/<\/injected>/.test(raw) && !/<injected>/.test(raw)) {
        return (h.send(res, 200, `<error>XML parsing error: not well-formed (mismatched tag 'injected')</error>`, "text/xml; charset=utf-8"), true);
      }
      const em = /<!ENTITY\s+(\w+)\s+"([^"]*)">/.exec(raw);
      if (em && raw.includes("&" + em[1] + ";")) {
        return (h.send(res, 200, `<result><value>${em[2]}</value></result>`, "text/xml; charset=utf-8"), true);
      }
      return (h.send(res, 200, `<result><value>parsed</value></result>`, "text/xml; charset=utf-8"), true);
    }
    return (h.send(res, 200, h.page("XML endpoint · Acme Lab", `<h1>XML import</h1>\n<p>POST an XML document to import it.</p>`), html), true);
  }

  return false;
}

function resolveFetch(value, base) {
  if (!value || value === "home") return `${base.origin || "http://localhost"}/wstg/inj/ssrf-marker`;
  try {
    return new URL(value, base.origin || "http://localhost").toString();
  } catch {
    return "";
  }
}
function isLoopback(target) {
  try {
    const h = new URL(target).hostname;
    return h === "localhost" || h === "127.0.0.1" || h === "::1";
  } catch {
    return false;
  }
}
