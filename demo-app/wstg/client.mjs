// WSTG client-side demo defects (v1.2). Deliberately vulnerable but SAFE pages under /wstg/client/* plus a JSON "lab
// manifest" at /wstg/client.json that the scanner's client-side tests read to discover them (no shop page links them).
// Every value is clearly fake; nothing runs attacker script, opens a real socket, or leaves the origin. Traps (safe
// look-alikes) are listed first in each manifest list and documented in client.md — they must NOT be reported.
// h = { send, page, esc, readBody, PRODUCTS, sessions, audit, DISCLOSE, PARTNER }.

// Lab manifest: planted pages by technique. The TRAP is listed first, so the scanner must reject it before the defect.
const MANIFEST = {
  html: [
    { url: "/wstg/client/htmlsafe", param: "msg" }, // TRAP 110: the reflection is HTML-escaped
    { url: "/wstg/client/html", param: "msg" },
  ],
  domxss: [
    { url: "/wstg/client/domsafe" }, // TRAP 111: the sink is textContent, not innerHTML
    { url: "/wstg/client/domxss" },
  ],
  iframe: [
    { url: "/wstg/client/iframesafe", param: "src" }, // TRAP 112: fixed sandboxed frame, ignores the parameter
    { url: "/wstg/client/iframe", param: "src" },
  ],
  credirect: [
    { url: "/wstg/client/credirectsafe" }, // TRAP 113: redirects only to a fixed internal path
    { url: "/wstg/client/credirect" },
  ],
  css: [
    { url: "/wstg/client/csssafe", param: "color" }, // TRAP 114: only an allow-listed colour word is used
    { url: "/wstg/client/css", param: "color" },
  ],
  resource: [
    { url: "/wstg/client/resourcesafe", param: "asset" }, // TRAP 115: loads a fixed stylesheet, ignores the parameter
    { url: "/wstg/client/resource", param: "asset" },
  ],
  websocket: [
    { url: "/wstg/client/websocketsafe" }, // TRAP 116: uses an encrypted wss:// endpoint
    { url: "/wstg/client/websocket" },
  ],
  postmessage: [
    { url: "/wstg/client/postmessagesafe" }, // TRAP 117: the handler checks event.origin and targets a named origin
    { url: "/wstg/client/postmessage" },
  ],
  storage: [{ url: "/wstg/client/storage" }],
};

export async function handle(req, res, url, h) {
  const p = url.pathname;
  const html = "text/html; charset=utf-8";
  if (p === "/wstg/client.json") {
    h.send(res, 200, MANIFEST, "application/json");
    return true;
  }

  // ---- HTML injection: the message is written into the DOM unescaped, so injected markup becomes real elements. ----
  if (p === "/wstg/client/html") {
    const msg = url.searchParams.get("msg") ?? "";
    return (h.send(res, 200, h.page("Message · Acme Lab", `<h1>Message board</h1>\n<div id="out">${msg}</div>`), html), true);
  }
  // TRAP 110: the same reflection, but HTML-escaped — the marker shows as text and never becomes an element.
  if (p === "/wstg/client/htmlsafe") {
    const msg = url.searchParams.get("msg") ?? "";
    return (h.send(res, 200, h.page("Message · Acme Lab", `<h1>Message board</h1>\n<div id="out">${h.esc(msg)}</div>`), html), true);
  }

  // ---- DOM-based XSS: inline script reads location.hash and writes it into innerHTML (a dangerous sink). ----
  if (p === "/wstg/client/domxss") {
    const body = `<h1>Welcome</h1>\n<div id="sink"></div>\n<script>\nfunction render(){ document.getElementById('sink').innerHTML = decodeURIComponent(location.hash.slice(1)); }\naddEventListener('hashchange', render); render();\n</script>`;
    return (h.send(res, 200, h.page("Welcome · Acme Lab", body), html), true);
  }
  // TRAP 111: the same source (location.hash) but written with the safe textContent sink.
  if (p === "/wstg/client/domsafe") {
    const body = `<h1>Welcome</h1>\n<div id="sink"></div>\n<script>\nfunction render(){ document.getElementById('sink').textContent = decodeURIComponent(location.hash.slice(1)); }\naddEventListener('hashchange', render); render();\n</script>`;
    return (h.send(res, 200, h.page("Welcome · Acme Lab", body), html), true);
  }

  // ---- Iframe injection: the "src" parameter becomes an <iframe> source. ----
  if (p === "/wstg/client/iframe") {
    const src = url.searchParams.get("src") ?? "";
    return (h.send(res, 200, h.page("Preview · Acme Lab", `<h1>Preview</h1>\n<iframe id="f" src="${src}" width="300" height="120"></iframe>`), html), true);
  }
  // TRAP 112: a fixed, sandboxed frame that ignores the parameter entirely.
  if (p === "/wstg/client/iframesafe") {
    return (h.send(res, 200, h.page("Preview · Acme Lab", `<h1>Preview</h1>\n<iframe sandbox src="/wstg/client/sandboxed" width="300" height="120"></iframe>`), html), true);
  }
  if (p === "/wstg/client/frame-marker") {
    return (h.send(res, 200, h.page("Framed marker · Acme Lab", `<p>NSP-FRAME-MARKER: this in-scope page was framed.</p>`), html), true);
  }
  if (p === "/wstg/client/sandboxed") {
    return (h.send(res, 200, h.page("Sandboxed · Acme Lab", `<p>A fixed, sandboxed demo frame.</p>`), html), true);
  }

  // ---- Client-side URL redirect: inline script navigates to whatever the fragment says (location.assign). ----
  if (p === "/wstg/client/credirect") {
    const body = `<h1>Redirecting…</h1>\n<script>\nfunction go(){ var d = decodeURIComponent(location.hash.slice(1)); if (d) location.assign(d); }\naddEventListener('hashchange', go); go();\n</script>`;
    return (h.send(res, 200, h.page("Redirect · Acme Lab", body), html), true);
  }
  // TRAP 113: a redirect that always goes to a fixed internal path and never reads the fragment.
  if (p === "/wstg/client/credirectsafe") {
    const body = `<h1>Redirecting…</h1>\n<script>\nvar fixed = '/wstg/client/redir-landing';\nfunction go(){ /* safe: never uses the fragment */ }\naddEventListener('click', go);\n</script>`;
    return (h.send(res, 200, h.page("Redirect · Acme Lab", body), html), true);
  }
  if (p === "/wstg/client/redir-landing") {
    return (h.send(res, 200, h.page("Landing · Acme Lab", `<h1>Landing page</h1>\n<p>An in-scope destination.</p>`), html), true);
  }

  // ---- CSS injection: the "color" value is reflected into a style= attribute unescaped. ----
  if (p === "/wstg/client/css") {
    const color = url.searchParams.get("color") ?? "black";
    return (h.send(res, 200, h.page("Theme · Acme Lab", `<h1>Theme preview</h1>\n<div id="box" style="color:${color}">Sample text</div>`), html), true);
  }
  // TRAP 114: only an allow-listed colour word is used; anything else falls back to a safe default.
  if (p === "/wstg/client/csssafe") {
    const raw = url.searchParams.get("color") ?? "black";
    const safe = /^[a-z]+$/i.test(raw) ? raw : "black";
    return (h.send(res, 200, h.page("Theme · Acme Lab", `<h1>Theme preview</h1>\n<div id="box" style="color:${safe}">Sample text</div>`), html), true);
  }

  // ---- Client resource manipulation: the "asset" parameter builds a stylesheet URL the page loads. ----
  if (p === "/wstg/client/resource") {
    const asset = url.searchParams.get("asset") ?? "/style.css";
    return (h.send(res, 200, h.page("Assets · Acme Lab", `<link rel="stylesheet" href="${asset}">\n<h1>Asset loader</h1>\n<p>The page's theme stylesheet is chosen by a parameter.</p>`), html), true);
  }
  // TRAP 115: a fixed stylesheet; the parameter is ignored.
  if (p === "/wstg/client/resourcesafe") {
    return (h.send(res, 200, h.page("Assets · Acme Lab", `<link rel="stylesheet" href="/style.css">\n<h1>Asset loader</h1>\n<p>The theme stylesheet is fixed.</p>`), html), true);
  }
  if (p === "/wstg/client/res-marker.css") {
    return (h.send(res, 200, "/* NSP-RESOURCE-MARKER: an in-scope stylesheet loaded from a parameter. */\n", "text/css; charset=utf-8"), true);
  }

  // ---- Insecure WebSocket: the page references an unencrypted ws:// endpoint (guarded so no socket is opened). ----
  if (p === "/wstg/client/websocket") {
    const body = `<h1>Live chat</h1>\n<p>Chat connects over a WebSocket.</p>\n<script>\n// Demo only: the scanner reads this statically; the call is guarded so no socket is opened.\nif (window.__nsp_never) { var ws = new WebSocket("ws://chat.acme.invalid/stream"); ws.onmessage = function(e){}; }\n</script>`;
    return (h.send(res, 200, h.page("Chat · Acme Lab", body), html), true);
  }
  // TRAP 116: the same code using the encrypted wss:// scheme.
  if (p === "/wstg/client/websocketsafe") {
    const body = `<h1>Live chat</h1>\n<p>Chat connects over a secure WebSocket.</p>\n<script>\nif (window.__nsp_never) { var ws = new WebSocket("wss://chat.acme.invalid/stream"); ws.onmessage = function(e){}; }\n</script>`;
    return (h.send(res, 200, h.page("Chat · Acme Lab", body), html), true);
  }

  // ---- Insecure postMessage: a message handler without an origin check and a wildcard-target send. ----
  if (p === "/wstg/client/postmessage") {
    const body = `<h1>Widget host</h1>\n<div id="box"></div>\n<script>\nwindow.addEventListener('message', function(e){ document.getElementById('box').textContent = String(e.data); });\nif (window.parent !== window) window.parent.postMessage('ready', '*');\n</script>`;
    return (h.send(res, 200, h.page("Widget · Acme Lab", body), html), true);
  }
  // TRAP 117: the handler checks event.origin and the send names a specific target origin.
  if (p === "/wstg/client/postmessagesafe") {
    const body = `<h1>Widget host</h1>\n<div id="box"></div>\n<script>\nwindow.addEventListener('message', function(e){ if (e.origin !== 'https://trusted.acme.test') return; document.getElementById('box').textContent = String(e.data); });\nif (window.parent !== window) window.parent.postMessage('ready', 'https://trusted.acme.test');\n</script>`;
    return (h.send(res, 200, h.page("Widget · Acme Lab", body), html), true);
  }

  // ---- Sensitive data in web storage: PII (not login tokens) stashed in localStorage. "theme" is a benign trap. ----
  if (p === "/wstg/client/storage") {
    const body = `<h1>Account</h1>\n<p>Your preferences are saved in this browser.</p>\n<script>\ntry {\n  localStorage.setItem('user_email', 'ada.lovelace@example.com');\n  localStorage.setItem('full_name', 'Ada Lovelace');\n  localStorage.setItem('home_address', '221 Baker Street London');\n  localStorage.setItem('theme', 'dark');\n  localStorage.setItem('cart_count', '3');\n} catch (e) {}\n</script>`;
    return (h.send(res, 200, h.page("Account · Acme Lab", body), html), true);
  }

  return false;
}
