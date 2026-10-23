// WSTG knowledge entries for the client-side area (OWASP WSTG 11 — Client-side Testing). One entry per finding kind
// this area emits, keyed by the exact kind string. Plain-English for a non-technical reader; concrete fixes.
import type { Knowledge } from "../knowledge.ts";
import { k, CWE, WSTG, CHEAT } from "./kb.ts";

export const clientKnowledge: Record<string, Knowledge> = {
  "html-injection": k(
    "client-side",
    "Text from the web address (or another input) is written into the page without being escaped, so HTML you supply becomes real page elements. We placed a harmless `<b>` marker and it turned into an actual bold element rather than being shown as text. Unlike the script-based XSS check, this is injected markup — links, iframes or a fake form.",
    "An attacker can rewrite what the page shows: inject a fake login box, a misleading message or a hidden frame, to trick or phish your users even without running a script.",
    "Escape user input before putting it in the page (`<` becomes `&lt;`), or set text with `element.textContent` instead of `innerHTML`. If you must allow some HTML, sanitise it with a vetted library such as DOMPurify (`DOMPurify.sanitize(input)`) and add a Content-Security-Policy.",
    [WSTG("11-Client-side_Testing/03-Testing_for_HTML_Injection"), CHEAT("Cross_Site_Scripting_Prevention_Cheat_Sheet"), CWE(79)],
  ),
  "dom-xss": k(
    "client-side",
    "A script running in the page takes attacker-controllable data (such as the part of the URL after `#`, the query string or `document.referrer`) and writes it into a dangerous place like `innerHTML`, `document.write` or `eval` — all in the browser, without the server ever seeing it. That flow lets injected markup or script take effect.",
    "An attacker can craft a link that runs their code in a victim's browser on your site: stealing sessions, keystrokes or data, or defacing the page — the classic impact of cross-site scripting.",
    "Never pass untrusted data to `innerHTML`, `document.write`, `eval`, `setAttribute('src'…)` or `insertAdjacentHTML`. Use safe sinks (`textContent`, `setAttribute` for safe attributes), sanitise with DOMPurify, and add a strict `Content-Security-Policy` (for example `script-src 'self'`) to limit the damage.",
    [WSTG("11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting"), CHEAT("DOM_based_XSS_Prevention_Cheat_Sheet"), CWE(79)],
  ),
  "iframe-injection": k(
    "client-side",
    "A value you control is used as the address of an `<iframe>` embedded in the page, so you can make the trusted page frame any content. We confirmed an in-scope marker URL ended up as a frame's source.",
    "An attacker can embed their own page inside yours to run phishing forms that look like they belong to your site, or to set up clickjacking, abusing the trust users place in your domain.",
    "Do not build iframe sources from user input. Map inputs to a fixed allow-list of permitted URLs, and constrain frames with the `sandbox` attribute and a `Content-Security-Policy` `frame-src`/`child-src` directive naming only trusted origins (`frame-src 'self' https://trusted.example`).",
    [WSTG("11-Client-side_Testing/09-Testing_for_Clickjacking"), CHEAT("Clickjacking_Defense_Cheat_Sheet"), CWE(1021)],
  ),
  "client-url-redirect": k(
    "client-side",
    "A script in the page reads an attacker-controllable value (such as the URL fragment or a query parameter) and uses it to navigate the browser via `location.assign`, `location.replace` or `location.href`. So the destination is chosen in the browser, not by a server redirect.",
    "An attacker can craft a link on your trusted domain that silently sends users to a malicious site — useful for phishing and for stealing OAuth tokens that pass through the address.",
    "Do not navigate to a URL taken from user input. Allow-list permitted destinations, or only accept relative paths you validate (`if (!/^\\/[a-z0-9/_-]*$/i.test(next)) next = '/'`). Never feed `location.hash`/`location.search` straight into `location.href`.",
    [WSTG("11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect"), CHEAT("Unvalidated_Redirects_and_Forwards_Cheat_Sheet"), CWE(601)],
  ),
  "css-injection": k(
    "client-side",
    "A value you control is written into a style context — a `<style>` block or a `style=` attribute — without escaping, so you can inject your own CSS. We injected a harmless inert CSS property through the input and it took effect in the page.",
    "Attackers can use CSS to steal data (attribute selectors that leak values character by character), overlay or hide parts of the page for UI-redress attacks, or load external resources that leak browsing.",
    "Do not place user input into style blocks or `style` attributes. If a value must affect styling, map it to a fixed set of safe class names, and escape or reject CSS metacharacters. Add a `Content-Security-Policy` with `style-src 'self'` and avoid `unsafe-inline` styles.",
    [WSTG("11-Client-side_Testing/05-Testing_for_CSS_Injection"), CHEAT("Cross_Site_Scripting_Prevention_Cheat_Sheet"), CWE(79)],
  ),
  "client-resource-manipulation": k(
    "client-side",
    "Attacker-controllable input is used to build the address of a resource the page then loads — a script, stylesheet, iframe or background request. We confirmed an in-scope marker URL became the source of a resource the page fetched.",
    "An attacker can point the page at a resource they control: a malicious script runs with your site's privileges, or a crafted request leaks data or reaches internal endpoints.",
    "Build resource URLs from a fixed allow-list, never from `location`/parameters. Validate that any dynamic part is a known value, require same-origin or specific trusted hosts, and use Subresource Integrity (`integrity=\"sha384-…\"`) plus a `Content-Security-Policy` to restrict where scripts and styles may come from.",
    [WSTG("11-Client-side_Testing/06-Testing_for_Client-side_Resource_Manipulation"), CHEAT("Content_Security_Policy_Cheat_Sheet"), CWE(99)],
  ),
  "websocket-insecure": k(
    "client-side",
    "The page opens a WebSocket over the plain, unencrypted `ws://` scheme instead of the encrypted `wss://`. We read this from the page's own WebSocket call. The server's Origin-checking behaviour cannot be verified from a browser, so this is observational.",
    "Traffic on a `ws://` connection can be read or altered by anyone on the network, and on an HTTPS page the browser treats it as insecure mixed content. Without an Origin check, other sites could also open connections.",
    "Always use `wss://` (TLS) for WebSockets: `new WebSocket('wss://host/path')`. On the server, check the `Origin` header of the handshake against an allow-list and authenticate the connection, and send tokens over the connection rather than in the URL.",
    [WSTG("11-Client-side_Testing/10-Testing_WebSockets"), CHEAT("Web_Socket_Cheat_Sheet"), CWE(319)],
  ),
  "postmessage-insecure": k(
    "client-side",
    "The page uses cross-window messaging (`window.postMessage`) unsafely: either a message handler does not check `event.origin` (so it trusts messages from any site), or a message is sent with the wildcard target origin `'*'` (so any framed site can read it). We found this in the page's script.",
    "An attacker's page can send messages your handler acts on — a path to DOM-based XSS or data theft — or can receive messages you meant to be private.",
    "In every `message` handler verify the sender: `window.addEventListener('message', e => { if (e.origin !== 'https://trusted.example') return; /* … */ })`, and never trust `e.data` blindly. When sending, name the exact target origin instead of `'*'`: `frame.postMessage(data, 'https://trusted.example')`.",
    [WSTG("11-Client-side_Testing/11-Testing_Web_Messaging"), CHEAT("HTML5_Security_Cheat_Sheet"), CWE(345)],
  ),
  "web-storage-sensitive": k(
    "client-side",
    "Sensitive or personal data (such as an email address, full name, postal address, card-like number or a long opaque identifier) is kept in the browser's `localStorage` or `sessionStorage`, where any script running on the page can read it. This is data other than login tokens, which are flagged separately.",
    "If any script is injected (cross-site scripting) or a third-party library is compromised, it can read this data straight out of storage. Web storage is also unencrypted on disk and never expires on its own.",
    "Do not store personal or sensitive data in web storage. Keep it on the server and fetch only what a screen needs; hold session identifiers in `HttpOnly` cookies. If something must live client-side, minimise it, avoid PII, and clear it when it is no longer needed (`sessionStorage.removeItem(key)`).",
    [WSTG("11-Client-side_Testing/12-Testing_Browser_Storage"), CHEAT("HTML5_Security_Cheat_Sheet"), CWE(922)],
  ),
};
