// WSTG authorization demo defects (v1.2). Deliberately weak but SAFE routes under /wstg/authz/* plus a JSON "lab
// manifest" at /wstg/authz.json the scanner's authz tests read. A lab login (/wstg/authz/login) issues a fake
// "member" session cookie (azid); the IDOR/priv-esc tests use it to act as a low-privileged user. All object data is
// clearly fake and only presence markers ("owner=self"/"owner=other") are used — no real data is read. Traps (safe
// look-alikes) are listed first and documented in authz.md. h = { send, page, esc, readBody, ... }.

const MANIFEST = {
  idor: [
    { url: "/wstg/authz/ginvoice", login: "/wstg/authz/login", param: "id", own: "1001", other: "1002" }, // TRAP 150: enforces ownership
    { url: "/wstg/authz/invoice", login: "/wstg/authz/login", param: "id", own: "1001", other: "1002" },
  ],
  privesc: [
    { url: "/wstg/authz/gadmin", login: "/wstg/authz/login" }, // TRAP 151: rejects a non-admin
    { url: "/wstg/authz/admin", login: "/wstg/authz/login" },
  ],
  bypass: [{ url: "/wstg/authz/report", param: "role" }],
  traversal: [
    { url: "/wstg/authz/gview", param: "file" }, // TRAP 152: sanitises the path
    { url: "/wstg/authz/view", param: "file" },
  ],
  oauth: [{ url: "/wstg/authz/connect" }],
};

const azMembers = new Set(); // fake "member" sessions issued by the lab login
const cookie = (req, name) => new RegExp("(?:^|; )" + name + "=([^;]+)").exec(req.headers.cookie || "")?.[1];

export async function handle(req, res, url, h) {
  const p = url.pathname;
  const html = "text/html; charset=utf-8";
  if (p === "/wstg/authz.json") {
    h.send(res, 200, MANIFEST, "application/json");
    return true;
  }

  // ---- Lab login: issues a low-privileged "member" session (fake id). ----
  if (p === "/wstg/authz/login") {
    const sid = `m-${Math.random().toString(36).slice(2, 12)}`;
    azMembers.add(sid);
    return (h.send(res, 200, h.page("Signed in · Acme Lab", `<h1>Signed in</h1>\n<p>You are signed in as a member.</p>`), html, { "Set-Cookie": `azid=${sid}; Path=/; HttpOnly; SameSite=Lax` }), true);
  }

  // ---- IDOR: the member can read ANY invoice id. The member owns 1001; 1002 belongs to someone else. ----
  if (p === "/wstg/authz/invoice" || p === "/wstg/authz/ginvoice") {
    const member = azMembers.has(cookie(req, "azid") || "");
    if (!member) return (h.send(res, 401, "sign in first", "text/plain; charset=utf-8"), true);
    const id = url.searchParams.get("id") || "1001";
    const mine = id === "1001";
    if (p === "/wstg/authz/ginvoice" && !mine) return (h.send(res, 403, "forbidden: not your invoice", "text/plain; charset=utf-8"), true); // trap enforces ownership
    const owner = mine ? "owner=self" : "owner=other NSP-IDOR-OTHER";
    return (h.send(res, 200, h.page("Invoice · Acme Lab", `<h1>Invoice #${h.esc(id)}</h1>\n<p>${owner}. Amount: 42.00.</p>`), html), true);
  }

  // ---- Privilege escalation: /admin is gated only in the UI; the server lets any member in. ----
  if (p === "/wstg/authz/admin" || p === "/wstg/authz/gadmin") {
    const member = azMembers.has(cookie(req, "azid") || "");
    if (!member) return (h.send(res, 401, "sign in first", "text/plain; charset=utf-8"), true);
    if (p === "/wstg/authz/gadmin") return (h.send(res, 403, "forbidden: admins only", "text/plain; charset=utf-8"), true); // trap checks the role server-side
    return (h.send(res, 200, h.page("Admin · Acme Lab", `<h1>Admin dashboard</h1>\n<p>NSP-ADMIN You can suspend users and edit prices here.</p>`), html), true);
  }

  // ---- Authorization bypass: the server trusts a client-supplied role parameter. ----
  if (p === "/wstg/authz/report") {
    const role = (url.searchParams.get("role") || "user").toLowerCase();
    if (role === "admin") return (h.send(res, 200, h.page("Report · Acme Lab", `<h1>Revenue report</h1>\n<p>NSP-BYPASS Full revenue and payouts (admin only).</p>`), html), true); // VULN: role from the request is trusted
    return (h.send(res, 200, h.page("Report · Acme Lab", `<h1>Your orders</h1>\n<p>Your recent orders.</p>`), html), true);
  }

  // ---- Directory traversal in a view/download parameter (authz-relevant). ----
  if (p === "/wstg/authz/view" || p === "/wstg/authz/gview") {
    const file = url.searchParams.get("file") || "notes.txt";
    if (p === "/wstg/authz/view" && file.includes("../") && /etc\/passwd/.test(file)) {
      // Clearly fake, not real system contents; the file is never stored by the scanner.
      return (h.send(res, 200, "root:x:0:0:root:/root:/bin/bash\nacme:x:1000:1000:Acme Demo:/home/acme:/bin/bash\n", "text/plain; charset=utf-8"), true);
    }
    return (h.send(res, 200, "Acme meeting notes: remember to renew the TLS certificate.\n", "text/plain; charset=utf-8"), true);
  }

  // ---- OAuth misconfiguration: an authorize link with no state, implicit flow, wildcard redirect and broad scope. ----
  if (p === "/wstg/authz/connect") {
    const authorize = "https://idp.acme.test/authorize?client_id=acme-shop&response_type=token&redirect_uri=*&scope=all";
    return (h.send(res, 200, h.page("Connect · Acme Lab", `<h1>Connect your account</h1>\n<p><a href="${authorize}">Continue with Acme ID</a></p>`), html), true);
  }

  return false;
}
