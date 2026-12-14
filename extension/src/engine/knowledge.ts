// The knowledge base: for every finding kind, a plain-language explanation, its impact, how to fix it and references.
// Written for anyone reading the report (a manager, a new tester), so: short sentences, no unexplained jargon.
// `remediation` is plain text: line breaks are kept and `backticks` mark code in the HTML report.
// Every kind in ARCHITECTURE.md's catalogue, and every `kind: "…"` the engine emits, has an entry (unit tested).
import type { Category, CheckId, CheckResult, Finding, Mode } from "../shared/types.ts";
import { CHECKS } from "../shared/types.ts";
import { WSTG_KNOWLEDGE } from "./knowledge-wstg/index.ts";

export type Knowledge = { category: Category; explanation: string; impact: string; remediation: string; references: string[] };

/** Display names for every category, in report order (the 16 checks first, then the extra categories). */
export const CATEGORY_NAMES: Record<Category, string> = {
  ...(Object.fromEntries(CHECKS.map((c) => [c.id, c.name])) as Record<CheckId, string>),
  stability: "Stability and errors",
  accessibility: "Accessibility",
  layout: "Layout and visual",
  api: "API behaviour",
  "ai-review": "AI page review",
  injection: "Injection (SQL, NoSQL, command, XXE, SSRF and more)",
  "client-side": "Client-side (XSS, HTML/CSS injection, redirects, storage, messaging)",
  session: "Session management",
  authn: "Authentication",
  authz: "Authorization",
  logic: "Business logic and file upload",
  crypto: "Transport and cryptography",
  "error-handling": "Error handling",
};

/** Every category in report order: the 16 checks, then the extra categories. */
export const CATEGORY_ORDER: Category[] = [...CHECKS.map((c) => c.id), "injection", "client-side", "session", "authn", "authz", "logic", "crypto", "error-handling", "stability", "accessibility", "layout", "api", "ai-review"];

/**
 * How the report groups categories in its findings section: security first, then functionality, user experience,
 * site health and AI review. Every category belongs to exactly one group (a unit test enforces it).
 */
export const CATEGORY_GROUPS: { id: string; name: string; categories: Category[] }[] = [
  { id: "security", name: "Security", categories: ["https-headers", "vapt", "injection", "client-side", "session", "authn", "authz", "logic", "crypto", "error-handling"] },
  { id: "functionality", name: "Functionality and stability", categories: ["stability", "buttons", "input-validation", "api", "broken-links"] },
  { id: "experience", name: "User experience and accessibility", categories: ["accessibility", "responsive", "layout", "browsers", "header-footer", "icons", "logo"] },
  { id: "site-health", name: "Site health and compliance", categories: ["cookie-banner", "policies", "general-headers", "page-titles", "robots", "favicon"] },
  { id: "ai", name: "AI page review", categories: ["ai-review"] },
];

/** One plain-language sentence per category: what it covers and why it matters. */
export const CATEGORY_DESCRIPTIONS: Record<Category, string> = {
  "https-headers": "Whether the site uses a secure connection (HTTPS) and sends the security instructions (headers) that tell browsers how to protect visitors.",
  "general-headers": "Other information the server sends with every page: what it reveals about itself, how pages are labelled, compressed and cached.",
  favicon: "The small icon shown in the browser tab, bookmarks and search results.",
  "page-titles": "The title of each page (shown in the browser tab and in search results) and its search description.",
  "broken-links": "Links and files (images, scripts, styles) that lead nowhere or fail to load.",
  buttons: "Whether buttons and other controls do something when pressed, without errors.",
  robots: "The small files that guide search engines (robots.txt, sitemap.xml) and tell security researchers how to report problems (security.txt).",
  icons: "Icons and icon-only buttons: whether they load and whether they have a name that screen readers can announce.",
  logo: "Whether the site shows its logo and whether clicking it takes you back to the home page, as visitors expect.",
  policies: "Links to the privacy policy, terms and cookie policy that visitors (and the law) expect to find.",
  "cookie-banner": "Whether visitors are asked before tracking cookies are used, and can say no as easily as yes.",
  "header-footer": "Whether the top (header) and bottom (footer) of the site are present, the same on every page and lined up properly.",
  responsive: "Whether the site works on phones and tablets as well as on a desktop computer.",
  browsers: "Whether the site behaves the same when visited as different browsers (Chrome, Firefox, Safari, Edge). It changes the browser's name tag (user agent), not its rendering engine.",
  "input-validation": "Whether forms accept correct information and politely refuse wrong or harmful input.",
  vapt: "Safe checks for common security weaknesses, stopping at proof that a weakness exists rather than exploiting it.",
  stability: "Crashes, error messages, failed requests and slow or frozen pages.",
  accessibility: "Whether people who use screen readers, keyboards or have low vision can use the site.",
  layout: "Visual problems such as overlapping or cut-off text and content that jumps around while loading.",
  api: "How the site's behind-the-scenes data requests (APIs) cope with unexpected input.",
  "ai-review": "Problems an AI reviewer spotted by looking at a page the way a person would.",
  injection: "Whether untrusted input can change a command the server runs — a database query, a system command, an XML or template lookup, or a request the server makes on your behalf.",
  "client-side": "Weaknesses that run in the visitor's browser: scripts or markup injected into the page, unsafe redirects, and data left in browser storage, messages or WebSocket connections.",
  session: "How the site keeps you logged in: whether the session identifier is protected, renewed at login, cleared at logout and timed out safely.",
  authn: "How the site checks who you are: password strength, lockout after wrong guesses, default accounts and the password-reset flow.",
  authz: "How the site checks what you are allowed to see or do, so one user cannot reach another user's data or an admin-only action.",
  logic: "Whether the site's rules can be bypassed by using features in an unexpected order or way, and whether file uploads are controlled.",
  crypto: "Whether information is protected in transit: the strength of the HTTPS connection and whether anything sensitive travels unencrypted.",
  "error-handling": "Whether error pages and messages give away technical detail (stack traces, versions, file paths) that helps an attacker.",
};

// ---- reference URLs (kept in one place so they are consistent) ----
const OWASP = {
  misconfig: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
  crypto: "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
  injection: "https://owasp.org/Top10/A03_2021-Injection/",
  access: "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
  auth: "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
  headersCs: "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
  hstsCs: "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
  cspCs: "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
  clickCs: "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
  tlsCs: "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
  sessionCs: "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
  xssCs: "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
  redirectCs: "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
  csrfCs: "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
  inputCs: "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html",
  sqlCs: "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
  errorCs: "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
  html5Cs: "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
  restCs: "https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html",
  authCs: "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
  secureHeaders: "https://owasp.org/www-project-secure-headers/",
  asvs: "https://owasp.org/www-project-application-security-verification-standard/",
  apiAuth: "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/",
};
const cwe = (n: number) => `https://cwe.mitre.org/data/definitions/${n}.html`;
const mdnHeader = (h: string) => `https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/${h}`;
const mdn = (path: string) => `https://developer.mozilla.org/en-US/docs/${path}`;
const wcag = (page: string) => `https://www.w3.org/WAI/WCAG21/Understanding/${page}.html`;
const google = (path: string) => `https://developers.google.com/search/docs/${path}`;
const GDPR_CONSENT = "https://gdpr-info.eu/art-7-gdpr/";
const GDPR_COOKIES = "https://gdpr.eu/cookies/";

const k = (category: Category, explanation: string, impact: string, remediation: string, references: string[]): Knowledge => ({ category, explanation, impact, remediation, references });

export const KNOWLEDGE: Record<string, Knowledge> = {
  // ---------------------------------------------------------------- https-headers
  "not-https": k(
    "https-headers",
    "The page is served over plain HTTP instead of HTTPS (the padlock in the address bar). Anything sent between the visitor and the site travels like a postcard: anyone on the same network can read or change it.",
    "Passwords, personal details and session cookies can be read on public Wi-Fi, and an attacker can inject fake content into the page. Browsers mark the site \"Not secure\", which costs trust and search ranking.",
    "1. Get a TLS certificate (free from Let's Encrypt, or from your host or CDN).\n2. Serve every page over HTTPS and redirect all HTTP requests to HTTPS with a 301.\n3. Once everything works over HTTPS, add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
    [OWASP.crypto, OWASP.tlsCs, cwe(319)],
  ),
  "no-https-redirect": k(
    "https-headers",
    "When someone types the address without \"https://\", the site answers over the insecure HTTP version instead of sending them to the secure one.",
    "Visitors who follow old links or type the address can end up on the unprotected version, where their data can be read or the page tampered with.",
    "Redirect every HTTP request to the same URL on HTTPS with a permanent (301) redirect.\nnginx: `server { listen 80; return 301 https://$host$request_uri; }`\nExpress: redirect when `req.secure` is false, or do it at the load balancer/CDN.\nThen add an HSTS header so browsers go straight to HTTPS next time.",
    [OWASP.hstsCs, OWASP.tlsCs, cwe(319)],
  ),
  "missing-hsts": k(
    "https-headers",
    "The site does not send the HSTS header (HTTP Strict Transport Security), an instruction that tells browsers \"always use the secure HTTPS version of this site, never the insecure one\".",
    "The first visit, or a visit from a typed address, can be silently downgraded to insecure HTTP on a hostile network (for example fake public Wi-Fi), exposing logins and cookies.",
    "Send this header on every HTTPS response:\n`Strict-Transport-Security: max-age=31536000; includeSubDomains`\nnginx: `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;`\nExpress: use `helmet()`; Next.js: add it under `headers()` in next.config.js.\nStart with a short max-age while testing; only add `preload` when every subdomain supports HTTPS.",
    [OWASP.hstsCs, mdnHeader("Strict-Transport-Security"), "https://hstspreload.org/"],
  ),
  "weak-hsts": k(
    "https-headers",
    "The site sends the HSTS header (which forces browsers to use HTTPS), but its time limit is too short or it leaves out subdomains, so the protection runs out quickly or has gaps.",
    "Once the short period expires, visitors are again exposed to downgrade attacks; subdomains not covered can be used to steal cookies.",
    "Use a max-age of at least one year and cover subdomains:\n`Strict-Transport-Security: max-age=31536000; includeSubDomains`\nCheck that every subdomain works over HTTPS before adding `includeSubDomains` or `preload`.",
    [OWASP.hstsCs, mdnHeader("Strict-Transport-Security")],
  ),
  "missing-csp": k(
    "https-headers",
    "The site has no Content Security Policy (CSP): a list that tells the browser which sources of scripts, styles and images are allowed. Think of it as a guest list for the code that may run on the page.",
    "If an attacker manages to slip a script into a page (cross-site scripting), nothing stops the browser from running it, so they could steal sessions or change what users see.",
    "Add a Content-Security-Policy header. A good starting point:\n`Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`\nRoll it out first as `Content-Security-Policy-Report-Only` to see what would break, then enforce it. Express: `helmet.contentSecurityPolicy()`; Next.js: `headers()` in next.config.js.",
    [OWASP.cspCs, mdnHeader("Content-Security-Policy"), "https://csp-evaluator.withgoogle.com/"],
  ),
  "weak-csp": k(
    "https-headers",
    "The site has a Content Security Policy (a guest list for scripts), but it contains loopholes such as `unsafe-inline`, `unsafe-eval` or wildcards (`*`) that let almost any script in.",
    "The policy gives a false sense of safety: an injected script would most likely still run.",
    "Remove `'unsafe-inline'`, `'unsafe-eval'` and wildcard sources from `script-src`.\nMove inline scripts into files, or allow them with nonces or hashes (`script-src 'self' 'nonce-<random>'`).\nCheck the result with Google's CSP Evaluator.",
    [OWASP.cspCs, mdnHeader("Content-Security-Policy"), "https://csp-evaluator.withgoogle.com/"],
  ),
  "missing-frame-protection": k(
    "https-headers",
    "The site does not tell browsers whether other websites may show its pages inside a frame (an embedded window). Without this, any site can embed it.",
    "A malicious site could show your page invisibly on top of its own and trick users into clicking buttons they cannot see (\"clickjacking\"), for example to change settings or confirm a payment.",
    "Send one of:\n`Content-Security-Policy: frame-ancestors 'self'` (modern)\n`X-Frame-Options: DENY` or `SAMEORIGIN` (older browsers)\nExpress: `helmet()` sets both; nginx: `add_header X-Frame-Options SAMEORIGIN always;`",
    [OWASP.clickCs, mdnHeader("X-Frame-Options"), cwe(1021)],
  ),
  "missing-nosniff": k(
    "https-headers",
    "The site does not send `X-Content-Type-Options: nosniff`. Without it, browsers may guess what kind of file they received instead of trusting the label, and can treat an uploaded text or image file as a script.",
    "If users can upload files, a disguised file could be run as code in other visitors' browsers.",
    "Send `X-Content-Type-Options: nosniff` on every response and make sure each file is served with the correct Content-Type.\nnginx: `add_header X-Content-Type-Options nosniff always;` Express: `helmet()`.",
    [OWASP.headersCs, mdnHeader("X-Content-Type-Options")],
  ),
  "missing-referrer-policy": k(
    "https-headers",
    "The site does not say how much of its page addresses may be passed on to other sites when a visitor clicks a link (the \"referrer\").",
    "Full page addresses, which can contain search terms, record numbers or tokens, may be shared with third-party sites and analytics providers.",
    "Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer` for sensitive apps).\nnginx: `add_header Referrer-Policy strict-origin-when-cross-origin always;` Express: `helmet()`.",
    [OWASP.headersCs, mdnHeader("Referrer-Policy")],
  ),
  "missing-permissions-policy": k(
    "https-headers",
    "The site does not limit which powerful browser features (camera, microphone, location, payment) its pages and embedded content may use.",
    "Embedded third-party content, or injected code, could ask visitors for access to their camera, microphone or location under your site's name.",
    "Send a Permissions-Policy that turns off what you do not use, for example:\n`Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`\nAllow a feature only for your own pages when needed: `geolocation=(self)`.",
    [OWASP.headersCs, mdnHeader("Permissions-Policy")],
  ),
  "missing-coop": k(
    "https-headers",
    "The site does not send a Cross-Origin-Opener-Policy (COOP) header, which keeps your pages in their own separate browser \"room\" when other sites open them in a new window.",
    "A site that opens yours in a pop-up can keep a handle on the window and use it for tricks such as redirecting it to a fake login page, or for certain data-leak attacks.",
    "Send `Cross-Origin-Opener-Policy: same-origin` (use `same-origin-allow-popups` if you rely on pop-ups such as OAuth or payment windows). Test sign-in flows afterwards.",
    [OWASP.headersCs, mdnHeader("Cross-Origin-Opener-Policy")],
  ),
  "insecure-cookie": k(
    "https-headers",
    "A cookie (a small note the site stores in the browser, often the login session) is missing protective flags: `Secure` (only sent over HTTPS), `HttpOnly` (hidden from page scripts) or `SameSite` (not sent with requests started by other sites).",
    "A session cookie without these flags can be stolen over insecure connections or by injected scripts, letting an attacker log in as the user; without SameSite, other sites can make requests on the user's behalf.",
    "Set session and authentication cookies like this:\n`Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax; Path=/`\nExpress: `cookie: { secure: true, httpOnly: true, sameSite: 'lax' }`. Use `SameSite=Strict` for highly sensitive apps.",
    [OWASP.sessionCs, mdnHeader("Set-Cookie"), cwe(614)],
  ),
  "mixed-content": k(
    "https-headers",
    "A secure (HTTPS) page loads some of its pieces, such as images, scripts or styles, over insecure HTTP. It is like locking the front door but leaving a window open.",
    "Insecure scripts and styles are blocked by browsers, which breaks the page; insecure images show a warning and can be swapped by an attacker on the network.",
    "Change every `http://` resource URL to `https://` (or a relative URL). Add `Content-Security-Policy: upgrade-insecure-requests` as a safety net. Search templates and the database (CMS content) for hard-coded `http://` links.",
    [mdn("Web/Security/Mixed_content"), OWASP.crypto, cwe(319)],
  ),
  "weak-tls": k(
    "https-headers",
    "The secure connection uses an outdated version of the encryption protocol (TLS 1.0/1.1) or weak settings. It is like a lock that still works but is known to be pickable.",
    "Attackers on the network may be able to weaken or break the encryption; modern browsers and compliance standards (such as PCI DSS) reject old TLS versions.",
    "Allow only TLS 1.2 and TLS 1.3 with modern cipher suites.\nnginx: `ssl_protocols TLSv1.2 TLSv1.3;`\nUse the Mozilla SSL Configuration Generator for your server, or the TLS settings of your CDN/load balancer.",
    [OWASP.tlsCs, "https://ssl-config.mozilla.org/", cwe(326)],
  ),
  "certificate-expiring": k(
    "https-headers",
    "The site's security certificate (its ID card for HTTPS) expires soon, or has already expired.",
    "When it expires, every visitor gets a full-page browser warning saying the site is not safe, and most will leave. APIs and apps that call the site stop working.",
    "Renew the certificate now and automate renewal (for example Let's Encrypt with certbot, or your host's/CDN's managed certificates). Add monitoring that alerts at least 30 days before expiry.",
    [OWASP.tlsCs, "https://letsencrypt.org/getting-started/", cwe(298)],
  ),

  // ---------------------------------------------------------------- general-headers
  "server-version-disclosure": k(
    "general-headers",
    "The server announces its software and exact version number (for example `Server: nginx/1.18.0`) to everyone. It is like a shop putting the brand and model of its lock on the door.",
    "Attackers can quickly look up known weaknesses for that exact version and target the site, especially if it is not up to date.",
    "Hide the version: nginx `server_tokens off;`, Apache `ServerTokens Prod` and `ServerSignature Off`, IIS: remove the Server header (`removeServerHeader=\"true\"` in request filtering). Keep the software patched either way.",
    [OWASP.misconfig, mdnHeader("Server"), cwe(497)],
  ),
  "powered-by-disclosure": k(
    "general-headers",
    "The site announces the technology it is built with in a header such as `X-Powered-By: Express` or `X-AspNet-Version`.",
    "This tells attackers which known weaknesses to try. On its own it is not a hole, but it makes finding one easier.",
    "Remove the header: Express `app.disable('x-powered-by')` (or `helmet()`); PHP `expose_php = Off`; ASP.NET `<httpRuntime enableVersionHeader=\"false\" />` and remove `X-Powered-By` in web.config; Next.js `poweredByHeader: false`.",
    [OWASP.misconfig, OWASP.headersCs, cwe(497)],
  ),
  "missing-content-type": k(
    "general-headers",
    "A response does not say what kind of content it is (HTML, JSON, image…), so the browser has to guess.",
    "Wrong guesses can show garbled pages, break downloads or, in the worst case, run a file as a script.",
    "Always send a Content-Type, for example `Content-Type: text/html; charset=utf-8` for pages and `application/json` for API responses. Most frameworks do this when you use their response helpers (`res.json()`, `res.type()`).",
    [mdnHeader("Content-Type"), OWASP.headersCs],
  ),
  "missing-charset": k(
    "general-headers",
    "The page does not say which character set (text encoding) it uses, so the browser has to guess how to turn bytes into letters.",
    "Accented letters, symbols and non-English text can show up as garbage characters, and in rare cases a wrong guess can be abused to slip scripts past filters.",
    "Declare UTF-8 in the header `Content-Type: text/html; charset=utf-8` and as the first element in `<head>`: `<meta charset=\"utf-8\">`.",
    [mdn("Web/HTML/Element/meta"), mdnHeader("Content-Type")],
  ),
  "no-compression": k(
    "general-headers",
    "Text files (pages, scripts, styles) are sent without compression (gzip or Brotli), so they are several times bigger than they need to be.",
    "Pages load more slowly, especially on mobile networks, which hurts user experience, conversion and search ranking, and increases bandwidth costs.",
    "Turn on compression for text types.\nnginx: `gzip on; gzip_types text/css application/javascript application/json image/svg+xml;` (or `brotli on;`)\nExpress: `app.use(compression())`. Most CDNs have a one-click setting.",
    ["https://developer.chrome.com/docs/lighthouse/performance/uses-text-compression", mdnHeader("Content-Encoding")],
  ),
  "sensitive-page-cached": k(
    "general-headers",
    "A page that shows private information (for example an account page) can be stored by the browser or by shared caches between the user and the site.",
    "On a shared or public computer the next person can press Back or open the cache and see the previous user's data; a shared proxy might serve one user's page to another.",
    "Send `Cache-Control: no-store` on pages and API responses that contain personal or sensitive data (and after login). Keep normal caching for public pages and static files.",
    [mdnHeader("Cache-Control"), OWASP.sessionCs, cwe(525)],
  ),

  // ---------------------------------------------------------------- favicon
  "missing-favicon": k(
    "favicon",
    "The site has no favicon: the small logo shown in the browser tab, bookmarks and search results.",
    "The site looks unfinished, is harder to find among many open tabs, and shows a generic icon in Google results. Browsers also keep requesting `/favicon.ico`, filling server logs with errors.",
    "Add an icon and link it in every page's `<head>`:\n`<link rel=\"icon\" href=\"/favicon.ico\" sizes=\"32x32\">`\n`<link rel=\"icon\" href=\"/icon.svg\" type=\"image/svg+xml\">`\n`<link rel=\"apple-touch-icon\" href=\"/apple-touch-icon.png\">` (180×180)",
    [mdn("Glossary/Favicon"), google("appearance/favicon-in-search")],
  ),
  "broken-favicon": k(
    "favicon",
    "The page points to a favicon (tab icon), but the file cannot be loaded or is not a valid image.",
    "Visitors see a blank or default icon in their tabs and bookmarks, and every page view causes a failed request.",
    "Check the `<link rel=\"icon\" href=\"…\">` path, make sure the file is deployed and returns 200 with an image Content-Type (`image/x-icon`, `image/png` or `image/svg+xml`).",
    [mdn("Glossary/Favicon"), google("appearance/favicon-in-search")],
  ),

  // ---------------------------------------------------------------- page-titles
  "missing-title": k(
    "page-titles",
    "The page has no title. The title is the text shown in the browser tab, in bookmarks and as the blue link in search results.",
    "Visitors cannot tell tabs apart, screen-reader users do not know which page they are on, and search engines show a made-up or empty title, so fewer people click.",
    "Give every page a unique, descriptive `<title>` in `<head>`, for example `<title>Order history – Acme Shop</title>`. In Next.js use the `metadata` export; in single-page apps set `document.title` on each route.",
    [wcag("page-titled"), google("appearance/title-link"), mdn("Web/HTML/Element/title")],
  ),
  "duplicate-title": k(
    "page-titles",
    "Several different pages share exactly the same title, so the tab text and search result look identical for each of them.",
    "Visitors and screen-reader users cannot tell the pages apart, and search engines may treat them as duplicates and show only one.",
    "Make each title describe its own page: put the specific part first and the site name last, e.g. `Pricing – Acme` and `Contact us – Acme`. Generate titles from the page's heading or data.",
    [google("appearance/title-link"), wcag("page-titled")],
  ),
  "title-length": k(
    "page-titles",
    "The page title is very short (not descriptive) or very long (it gets cut off in tabs and search results).",
    "Search results show a truncated or unhelpful title, so fewer people click; long titles also make tabs hard to read.",
    "Aim for a title of roughly 10–60 characters that names the page first and the site last, for example `Reset your password – Acme`.",
    [google("appearance/title-link"), wcag("page-titled")],
  ),
  "missing-meta-description": k(
    "page-titles",
    "The page has no meta description, the short summary search engines may show under the title in results.",
    "Search engines pick a random snippet of text from the page instead, which can be less inviting, so fewer people click through.",
    "Add a one- or two-sentence summary per page in `<head>`:\n`<meta name=\"description\" content=\"Track your orders and download invoices.\">`\nKeep it unique and under about 160 characters.",
    [google("appearance/snippet"), mdn("Web/HTML/Element/meta/name")],
  ),

  // ---------------------------------------------------------------- broken-links
  "dead-link": k(
    "broken-links",
    "A link on the site leads to a page that does not exist or returns an error (for example \"404 Not Found\").",
    "Visitors hit a dead end and lose trust, tasks cannot be completed, and search engines see the site as poorly maintained.",
    "Fix the link's address, or restore the missing page. If the page moved, add a permanent (301) redirect from the old address to the new one. Re-run the check after deploying.",
    [mdn("Web/HTTP/Status/404"), google("crawling-indexing/http-network-errors")],
  ),
  "broken-external-link": k(
    "broken-links",
    "A link to another website is broken: that site returns an error or the page no longer exists.",
    "Visitors who follow it land on an error page, which looks careless and may stop them finding information they need.",
    "Update the link to the page's new address, link to an archived copy, or remove the link. Review outbound links regularly, since other sites change without notice.",
    [mdn("Web/HTTP/Status/404"), wcag("link-purpose-in-context")],
  ),
  "broken-resource": k(
    "broken-links",
    "A file the page needs, such as an image, script, style sheet or font, failed to load.",
    "Parts of the page may be missing, unstyled or not working (a missing script can break buttons and forms).",
    "Check the file path and deployment (case-sensitive file names are a common cause), make sure the file returns 200 and is allowed by any CSP or CORS rules. Use the browser's Network tab to see the failing request.",
    [mdn("Web/HTTP/Status/404"), "https://developer.chrome.com/docs/devtools/network"],
  ),

  // ---------------------------------------------------------------- buttons
  "dead-control": k(
    "buttons",
    "A button or link was pressed and nothing visible happened: no new page, no message, no change.",
    "Users think the site is broken, click repeatedly, or give up on what they were trying to do.",
    "Check the control's click handler or link target and look for errors in the browser console. If the action takes time, show progress (a spinner or \"Saving…\"); if it is not available, disable it and say why.",
    [wcag("name-role-value"), mdn("Web/HTML/Element/button")],
  ),
  "button-error": k(
    "buttons",
    "Pressing a button caused an error, either a message on screen, a failed request or a script error in the background.",
    "The feature behind the button does not work for users, and they may lose what they entered.",
    "Reproduce with the steps below while watching the browser console and Network tab, fix the failing code or request, and show a clear, friendly message if something can legitimately fail.",
    [OWASP.errorCs, mdn("Web/API/Window/error_event")],
  ),

  // ---------------------------------------------------------------- robots
  "missing-robots-txt": k(
    "robots",
    "The site has no robots.txt file. This small text file at the site root tells search engines which parts of the site they may visit.",
    "Search engines crawl everything, including pages you may not want indexed (search results, admin areas), and requests for the missing file show up as errors in logs.",
    "Create `/robots.txt`, for example:\n`User-agent: *`\n`Disallow: /admin/`\n`Sitemap: https://www.example.com/sitemap.xml`\nNote: robots.txt is public and is not a security control; protect private areas with a login.",
    [google("crawling-indexing/robots/intro"), "https://www.rfc-editor.org/rfc/rfc9309"],
  ),
  "robots-blocks-all": k(
    "robots",
    "The robots.txt file tells all search engines not to visit any page (`Disallow: /`). This is common on test sites but a serious mistake on a live site.",
    "If this is the live site, it will disappear from Google and other search engines, and nobody will find it through search.",
    "On the live site, remove `Disallow: /` and block only what should stay out of search. Make sure staging settings are not deployed to production (generate robots.txt per environment).",
    [google("crawling-indexing/robots/intro"), google("crawling-indexing/robots/create-robots-txt")],
  ),
  "robots-reveals-paths": k(
    "robots",
    "The public robots.txt file lists private-looking paths such as `/admin` or `/backup`. Anyone can read this file, so it works like a map of places you would rather keep quiet.",
    "Attackers read robots.txt first and go straight to the listed areas. If any of them are not properly protected, they are now easy to find.",
    "Do not list secret areas in robots.txt. Protect them with authentication instead, and use `<meta name=\"robots\" content=\"noindex\">` or the `X-Robots-Tag: noindex` header to keep pages out of search.",
    [OWASP.misconfig, google("crawling-indexing/block-indexing"), cwe(200)],
  ),
  "missing-sitemap": k(
    "robots",
    "The site has no sitemap.xml, a list of the pages you want search engines to know about.",
    "New or deep pages may be found slowly or not at all by search engines.",
    "Generate `/sitemap.xml` listing your public pages (most CMSs and frameworks have a plugin or built-in option; Next.js has `app/sitemap.ts`), reference it in robots.txt with `Sitemap: https://…/sitemap.xml`, and submit it in Google Search Console.",
    [google("crawling-indexing/sitemaps/overview"), google("crawling-indexing/sitemaps/build-sitemap")],
  ),
  "missing-security-txt": k(
    "robots",
    "The site has no `/.well-known/security.txt` file, the standard place that tells security researchers how to report a problem they find.",
    "People who discover a weakness do not know whom to tell, so reports get lost, go to the wrong place or are published without warning.",
    "Create `/.well-known/security.txt` with at least:\n`Contact: mailto:security@example.com`\n`Expires: 2027-12-31T23:59:59Z`\nOptionally add `Policy:` linking to your disclosure policy. securitytxt.org has a generator.",
    ["https://www.rfc-editor.org/rfc/rfc9116", "https://securitytxt.org/"],
  ),

  // ---------------------------------------------------------------- icons
  "broken-icon": k(
    "icons",
    "An icon on the page (an image or icon-font symbol) failed to load, so an empty box, a broken-image symbol or a wrong character is shown instead.",
    "Buttons that rely on icons become unclear (a missing magnifying glass or bin icon), and the site looks broken.",
    "Check the icon file paths or icon-font loading (font files, CORS for fonts on another domain, CSP `font-src`/`img-src`). Prefer inline SVG icons, which cannot fail to load separately.",
    [mdn("Web/HTML/Element/img"), mdn("Web/CSS/@font-face")],
  ),
  "unnamed-control": k(
    "icons",
    "A button or link has no name that assistive technology can read, typically an icon-only button (like a menu or search icon) with no text label.",
    "Screen-reader users hear only \"button\" and cannot tell what it does; voice-control users cannot say its name to press it.",
    "Give the control an accessible name: visible text, or `aria-label`, for example `<button aria-label=\"Search\"><svg aria-hidden=\"true\">…</svg></button>`. For image links, set the image's `alt` to the link's purpose.",
    [wcag("name-role-value"), wcag("non-text-content")],
  ),

  // ---------------------------------------------------------------- logo
  "missing-logo": k(
    "logo",
    "No logo was found at the top of the page. Visitors expect the brand logo in the header, usually at the top left.",
    "Visitors may be unsure which site they are on, which weakens the brand and trust, especially on pages reached from search.",
    "Show the logo in the site header on every page, as an image with meaningful alt text (`alt=\"Acme home\"`) or an inline SVG with a title.",
    [wcag("consistent-identification"), mdn("Web/HTML/Element/header")],
  ),
  "logo-not-clickable": k(
    "logo",
    "The logo in the header is not a link. Most people expect clicking the logo to take them back to the home page.",
    "Visitors who try it find nothing happens and have to look for another way home, which is frustrating and can feel broken.",
    "Wrap the logo in a link to the home page: `<a href=\"/\"><img src=\"/logo.svg\" alt=\"Acme home\"></a>`.",
    [wcag("consistent-navigation"), mdn("Web/HTML/Element/a")],
  ),
  "logo-wrong-link": k(
    "logo",
    "Clicking the logo takes visitors somewhere other than the home page (or to a broken or external address).",
    "Visitors who use the logo to \"start over\" end up in the wrong place, which is confusing.",
    "Point the logo link at the site's home page (`href=\"/\"`, or the app's dashboard for logged-in areas) and use the same target on every page.",
    [wcag("consistent-navigation"), mdn("Web/HTML/Element/a")],
  ),

  // ---------------------------------------------------------------- policies
  "missing-privacy-policy": k(
    "policies",
    "No link to a privacy policy was found. A privacy policy tells visitors what personal data the site collects, why, and what their rights are.",
    "Most privacy laws (GDPR, UK GDPR, CCPA and others) require one when personal data is collected, so its absence is a legal and trust risk; app stores and ad platforms also require it.",
    "Publish a privacy policy written for your actual data use (ideally reviewed by legal) and link to it from the footer of every page and from forms that collect personal data.",
    ["https://gdpr-info.eu/art-13-gdpr/", "https://gdpr-info.eu/art-12-gdpr/"],
  ),
  "missing-terms": k(
    "policies",
    "No link to terms of service (terms and conditions) was found. Terms set out the rules for using the site and the business's responsibilities.",
    "Without terms, disputes about use, payments, refunds or liability are harder to handle, and some partners and payment providers require them.",
    "Publish terms of service suited to your business (with legal review) and link to them from the footer and from sign-up and checkout pages.",
    [wcag("consistent-navigation"), "https://gdpr-info.eu/art-12-gdpr/"],
  ),
  "missing-cookie-policy": k(
    "policies",
    "No cookie policy was found. A cookie policy lists the cookies and similar trackers the site uses and what each is for.",
    "Where cookie consent laws apply (EU ePrivacy rules, GDPR), visitors must be told clearly about cookies; missing information is a compliance risk.",
    "Publish a cookie policy (or a cookie section in the privacy policy) listing each cookie, its purpose and duration, and link it from the footer and the cookie banner.",
    [GDPR_COOKIES, GDPR_CONSENT],
  ),
  "broken-policy-link": k(
    "policies",
    "A link to a policy page (privacy, terms or cookies) exists but leads to an error or missing page.",
    "Visitors and regulators cannot read the policy, which counts the same as not having one, and looks careless.",
    "Fix the link target or restore the page, and include policy pages in your release checks.",
    ["https://gdpr-info.eu/art-12-gdpr/", mdn("Web/HTTP/Status/404")],
  ),

  // ---------------------------------------------------------------- cookie-banner
  "missing-cookie-banner": k(
    "cookie-banner",
    "The site sets non-essential cookies (for example analytics or advertising) but does not show a cookie banner asking visitors for permission.",
    "In the EU, UK and other places, using tracking cookies without consent breaks privacy law and can lead to complaints and fines.",
    "Add a consent banner (a consent management platform or your own) that asks before any non-essential cookie or tracker is set, explains the purposes and links to the cookie policy. Load analytics and ad scripts only after consent.",
    [GDPR_COOKIES, GDPR_CONSENT],
  ),
  "no-reject-option": k(
    "cookie-banner",
    "The cookie banner makes it easy to accept but offers no equally easy way to say no (for example only \"Accept\" and \"Settings\").",
    "Regulators treat consent obtained this way as invalid, so tracking is unlawful in the EU/UK; it also annoys visitors.",
    "Show a \"Reject all\" button next to \"Accept all\", with the same size and prominence, on the first layer of the banner. Remember the choice and let users change it later.",
    [GDPR_CONSENT, GDPR_COOKIES],
  ),
  "tracking-before-consent": k(
    "cookie-banner",
    "Tracking cookies or tracking requests (analytics, ads, social pixels) start before the visitor has answered the cookie banner.",
    "The consent banner does not actually protect visitors: tracking happens anyway, which breaks consent rules and makes the banner misleading.",
    "Block non-essential scripts until consent is given: load them through your consent manager, use Google Consent Mode with everything denied by default, or tag scripts as `type=\"text/plain\"` until the user accepts.",
    [GDPR_CONSENT, GDPR_COOKIES],
  ),

  // ---------------------------------------------------------------- header-footer
  "missing-header": k(
    "header-footer",
    "The page has no recognisable header, the top area that usually holds the logo and main menu.",
    "Visitors lose their way around the site, and screen-reader users cannot jump to the main navigation.",
    "Use the same site header on every page, marked up as `<header>` with the main menu in `<nav>`. Use a shared layout component so no page is missed.",
    ["https://www.w3.org/WAI/ARIA/apg/practices/landmark-regions/", wcag("consistent-navigation")],
  ),
  "missing-footer": k(
    "header-footer",
    "The page has no footer, the bottom area that usually holds contact details, policy links and copyright.",
    "Visitors cannot find contact or policy links where they expect them, which hurts trust and can be a compliance problem if policies are only linked there.",
    "Add the shared site footer (`<footer>`) to every page through a common layout, with links to contact, privacy, terms and cookies.",
    ["https://www.w3.org/WAI/ARIA/apg/practices/landmark-regions/", mdn("Web/HTML/Element/footer")],
  ),
  "header-inconsistent": k(
    "header-footer",
    "The header differs between pages: menu items, order or logo change from page to page.",
    "Visitors have to re-learn the navigation on each page and may not find things; it also suggests pages built from different, outdated templates.",
    "Render the header from one shared layout component and keep menu items in the same order everywhere (WCAG 3.2.3 Consistent Navigation).",
    [wcag("consistent-navigation"), wcag("consistent-identification")],
  ),
  "footer-inconsistent": k(
    "header-footer",
    "The footer differs between pages (different links, missing policy links, different text).",
    "Important links such as privacy or contact are missing on some pages, and the site looks inconsistent.",
    "Use one shared footer component on every page and keep its links in the same order.",
    [wcag("consistent-navigation"), mdn("Web/HTML/Element/footer")],
  ),
  "header-footer-misaligned": k(
    "header-footer",
    "The header or footer is not lined up with the rest of the page: it is narrower, wider or shifted to one side compared with the main content.",
    "The page looks unpolished and less trustworthy; on small screens a misaligned header can push content off screen.",
    "Use the same container width and side padding for header, main content and footer (for example a shared `.container { max-width: 1200px; margin: 0 auto; padding: 0 16px; }`), and check at phone, tablet and desktop sizes.",
    [wcag("reflow"), mdn("Web/CSS/CSS_box_alignment")],
  ),

  // ---------------------------------------------------------------- responsive
  "horizontal-overflow": k(
    "responsive",
    "At a phone or tablet screen size, the page is wider than the screen, so visitors have to scroll sideways to see everything.",
    "On phones, content is cut off or the whole page wobbles sideways; buttons and text can end up out of reach. Mobile visitors often leave.",
    "Find the element that is too wide (in DevTools, look for fixed widths, wide tables or images) and make it flexible: `max-width: 100%` on images, `overflow-x: auto` on tables, and avoid fixed pixel widths. Test at 320–390 px wide.",
    [wcag("reflow"), google("crawling-indexing/mobile/mobile-sites-mobile-first-indexing")],
  ),
  "no-viewport-meta": k(
    "responsive",
    "The page lacks the viewport setting that tells phones to show it at device width. Without it, phones show a tiny zoomed-out desktop page.",
    "On phones the text is unreadably small and users have to pinch and zoom; search engines treat the page as not mobile-friendly.",
    "Add to every page's `<head>`:\n`<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">`\nDo not disable zoom (avoid `user-scalable=no` and `maximum-scale=1`).",
    [mdn("Web/HTML/Viewport_meta_tag"), google("crawling-indexing/mobile/mobile-sites-mobile-first-indexing")],
  ),
  "small-tap-target": k(
    "responsive",
    "Some buttons or links are too small (or too close together) to tap reliably with a finger.",
    "Mobile users tap the wrong thing or have to try several times; people with shaky hands or limited dexterity may not be able to use them at all.",
    "Make touch targets at least 24×24 CSS pixels (44×44 is better) with space between them, for example by adding padding: `.icon-btn { min-width: 44px; min-height: 44px; }`.",
    ["https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html", wcag("target-size")],
  ),
  "small-text": k(
    "responsive",
    "Some text is very small on a phone screen (under about 12 px), hard to read without zooming.",
    "Mobile visitors struggle to read content, especially people with less-than-perfect eyesight, and may give up.",
    "Use a base font size of at least 16px for body text on mobile and relative units (`rem`), for example `body { font-size: 1rem; }`. Avoid shrinking text with fixed small sizes in media queries.",
    [wcag("resize-text"), google("crawling-indexing/mobile/mobile-sites-mobile-first-indexing")],
  ),
  "content-hidden-on-mobile": k(
    "responsive",
    "Content or controls visible on desktop are hidden or unreachable at phone size (for example a menu or button that disappears).",
    "Mobile visitors cannot get to features that desktop users have, and search engines that index the mobile version miss that content.",
    "Make sure every important element is available on small screens, for example inside a working menu (\"hamburger\") or stacked below. Check `display: none` rules in mobile media queries.",
    [wcag("reflow"), google("crawling-indexing/mobile/mobile-sites-mobile-first-indexing")],
  ),

  // ---------------------------------------------------------------- browsers
  "browser-difference": k(
    "browsers",
    "When the site was visited pretending to be a different browser (for example Safari or Firefox), it behaved differently: different content, errors or missing features. This check changes the browser's \"name tag\" (user agent), not the actual rendering engine.",
    "Visitors using that browser may get a broken or reduced experience, and you may be losing customers without knowing it.",
    "Avoid deciding what to send based on the browser name (user-agent sniffing). Use feature detection instead (`if ('IntersectionObserver' in window)`), and test the real browsers your audience uses (for example Playwright with Firefox and WebKit, or a device cloud).",
    [mdn("Web/HTTP/Browser_detection_using_the_user_agent"), mdn("Learn/Tools_and_testing/Cross_browser_testing")],
  ),
  "browser-blocked": k(
    "browsers",
    "The site refused or showed an \"unsupported browser\" message when visited as a different browser (judged by its user-agent name tag).",
    "Real visitors on that browser are turned away even though modern browsers can usually run the site fine.",
    "Remove browser blocks based on the user-agent string; support all current major browsers, and if a feature is truly missing, detect the feature and show a specific message instead of blocking the whole site.",
    [mdn("Web/HTTP/Browser_detection_using_the_user_agent"), mdn("Learn/Tools_and_testing/Cross_browser_testing")],
  ),

  // ---------------------------------------------------------------- input-validation
  "form-accepts-invalid": k(
    "input-validation",
    "A form accepted information that is clearly wrong, such as a badly formed email address, letters in a phone number or an impossible date, without complaining.",
    "Bad data gets stored (orders that cannot be delivered, emails that never arrive), customers are not told about their typo, and unchecked input can be a door for attacks.",
    "Validate every field both in the browser (for quick feedback) and on the server (for safety). Use proper input types and rules, e.g. `<input type=\"email\" required>`, `pattern`, `min`/`max`, and repeat the same checks on the server with a schema library (zod, Joi, class-validator, Django forms).",
    [OWASP.inputCs, cwe(20), wcag("error-identification")],
  ),
  "form-rejects-valid": k(
    "input-validation",
    "A form refused information that is perfectly correct, for example a valid email with a \"+\", a name with an apostrophe (O'Brien) or an international phone number.",
    "Real customers cannot sign up, buy or contact you, and you lose business without seeing why.",
    "Loosen the rule that rejected the value: allow international formats, apostrophes, hyphens and accented letters in names, and `+` in emails. Test validation rules with a list of real-world examples.",
    [OWASP.inputCs, wcag("error-suggestion")],
  ),
  "form-validation-missing": k(
    "input-validation",
    "When wrong or missing information was entered, the form gave no clear message saying what was wrong and how to fix it.",
    "Users get stuck, do not know why the form will not submit, and abandon it; screen-reader users get no feedback at all.",
    "Show a clear message next to each problem field (\"Enter an email like name@example.com\"), link it with `aria-describedby`, mark the field `aria-invalid=\"true\"`, and move focus to the first error.",
    [wcag("error-identification"), wcag("error-suggestion"), OWASP.inputCs],
  ),
  "form-crash": k(
    "input-validation",
    "Submitting the form with unusual input made the page or the server crash (an error page, a frozen page or a script error).",
    "Users lose what they typed; a crash on unexpected input also often points to missing checks that attackers can use.",
    "Find the error in the server log or browser console for the steps below, add validation for that input, and handle failures gracefully with a friendly message while keeping the user's input.",
    [OWASP.errorCs, OWASP.inputCs, cwe(20)],
  ),
  "input-reflected-unescaped": k(
    "input-validation",
    "Text typed into the site was shown back on the page exactly as typed, including special characters like `<` and `\"`. The page treats user text as part of its own code instead of as plain text.",
    "This is the usual first step to cross-site scripting: an attacker could craft a link that runs their script in a victim's browser and steals their session.",
    "Escape (encode) all user-supplied text when putting it into HTML, so `<` becomes `&lt;`. Use your framework's safe templating (React JSX, Angular, Jinja autoescape) and avoid raw HTML insertion (`innerHTML`, `dangerouslySetInnerHTML`, `v-html`). Add a Content Security Policy as a second layer.",
    [OWASP.xssCs, OWASP.injection, cwe(79)],
  ),
  "input-server-error": k(
    "input-validation",
    "Sending unusual input (such as a quote mark, very long text or unexpected characters) made the server answer with an error (status 500).",
    "The server is not checking input before using it; users see an error, and such errors often reveal weaknesses that attackers look for.",
    "Validate input on the server before using it, use parameterised database queries, and answer bad input with a clear 400 response instead of crashing. Check the server log for the exact failure.",
    [OWASP.inputCs, OWASP.errorCs, cwe(20)],
  ),
  "no-length-limit": k(
    "input-validation",
    "A text field accepted an extremely long entry (thousands of characters) with no limit.",
    "Huge inputs can break page layouts, fill the database, slow the server down or crash it, and can be used to cause disruption.",
    "Set a sensible maximum on each field in the browser (`maxlength=\"200\"`) and enforce the same limit on the server (for example `z.string().max(200)`) plus a request body size limit (`express.json({ limit: '100kb' })`).",
    [OWASP.inputCs, cwe(770)],
  ),

  // ---------------------------------------------------------------- vapt
  clickjacking: k(
    "vapt",
    "Pages of this site can be shown inside a frame on any other website. A malicious site can lay your page invisibly over its own buttons (\"clickjacking\").",
    "Logged-in users could be tricked into clicking hidden buttons on your site, for example to change settings, make a purchase or grant permissions.",
    "Forbid framing by other sites with `Content-Security-Policy: frame-ancestors 'self'` and, for older browsers, `X-Frame-Options: DENY` (or `SAMEORIGIN`). If some pages must be embeddable, list the allowed sites explicitly in `frame-ancestors`.",
    [OWASP.clickCs, cwe(1021), mdnHeader("X-Frame-Options")],
  ),
  "cors-misconfig": k(
    "vapt",
    "The server's CORS rules (which decide whether other websites may read its data from a visitor's browser) let any site in, for example by echoing back whichever site is asking, sometimes together with the user's login cookies.",
    "A malicious site visited by a logged-in user could read that user's private data from your API in the background.",
    "Allow only a fixed list of trusted origins: check the `Origin` header against an allow-list and only then send `Access-Control-Allow-Origin: https://app.example.com`. Never reflect any origin together with `Access-Control-Allow-Credentials: true`, and do not use `*` for authenticated APIs.\nExpress: `cors({ origin: ['https://app.example.com'], credentials: true })`.",
    [mdnHeader("Access-Control-Allow-Origin"), OWASP.access, cwe(942)],
  ),
  "reflected-xss": k(
    "vapt",
    "Text placed in the page address was inserted into the page as live code (cross-site scripting, XSS). The spider proved it with a harmless marker; an attacker would use a script instead.",
    "An attacker can send victims a link that runs their script on your site, steal session cookies, show fake login forms or act as the user.",
    "Encode all untrusted input when outputting it (HTML-encode in HTML, JavaScript-encode in scripts, URL-encode in links). Use auto-escaping templates, never build HTML from strings with user input, and add a strict Content Security Policy as a backup.",
    [OWASP.xssCs, OWASP.injection, cwe(79)],
  ),
  "open-redirect": k(
    "vapt",
    "A parameter in the address (such as `?next=` or `?redirect=`) can send visitors to any other website. Your trusted address becomes a launch pad to someone else's site.",
    "Phishers can send links that start on your real domain but land on a fake copy of your login page, making scams much more convincing.",
    "Only redirect to relative paths or to an allow-list of your own domains. For example, accept `next` only if it starts with a single `/` (not `//`) and reject full URLs, or map short keys to known destinations.",
    [OWASP.redirectCs, cwe(601)],
  ),
  "exposed-sensitive-file": k(
    "vapt",
    "A file that should never be public (for example `.env`, `.git/config` or a backup archive) can be downloaded by anyone. The spider only confirmed it exists; it did not keep its contents.",
    "Such files often contain passwords, API keys, database details or source code, which can lead to a full compromise of the site and its data.",
    "Remove the file from the web root now and block such paths in the server (nginx: `location ~ /\\.(?!well-known) { deny all; }`). Then assume any secrets in it are leaked: rotate passwords and keys. Fix the deployment so these files are never copied to the server.",
    [OWASP.misconfig, cwe(538), cwe(200)],
  ),
  "directory-listing": k(
    "vapt",
    "Visiting a folder address shows a list of all the files in it, like an open filing cabinet.",
    "Anyone can browse and download files that were never meant to be linked, including backups, other users' uploads or configuration files.",
    "Turn off directory listing: nginx `autoindex off;`, Apache `Options -Indexes`, IIS: disable Directory Browsing. Serve an index page or a 403/404 for folders.",
    [OWASP.misconfig, cwe(548)],
  ),
  "trace-enabled": k(
    "vapt",
    "The server answers HTTP TRACE requests, a debugging feature that echoes the request back, including its headers.",
    "It has little legitimate use in production and, combined with other flaws, can help attackers read sensitive headers; security audits flag it.",
    "Disable TRACE (and TRACK): Apache `TraceEnable off`; nginx: `if ($request_method = TRACE) { return 405; }`; IIS: deny the verb in request filtering. Allow only the methods your app uses.",
    [OWASP.misconfig, cwe(693)],
  ),
  "sql-error-disclosure": k(
    "vapt",
    "Putting a single quote (') in an input made the site show a database error message. This suggests user input is pasted straight into database commands.",
    "This is a classic sign of SQL injection: an attacker could read, change or delete data in the database. The error text also reveals internal details.",
    "Use parameterised queries or an ORM everywhere, never build SQL by joining strings with user input, e.g. `db.query('SELECT * FROM users WHERE id = ?', [id])`. Show a generic error page to users and log details only on the server.",
    [OWASP.sqlCs, OWASP.injection, cwe(89)],
  ),
  "insecure-form-action": k(
    "vapt",
    "A form sends what the user types to an insecure (HTTP) address, even if the page itself looks secure.",
    "Passwords and personal data typed into this form travel unencrypted and can be read by anyone on the network.",
    "Change the form's `action` to an HTTPS URL (or a relative path such as `action=\"/login\"`) and make sure the endpoint only accepts HTTPS.",
    [OWASP.crypto, cwe(319)],
  ),
  "token-in-storage": k(
    "vapt",
    "A login token (the digital key that keeps you signed in) is kept in the browser's localStorage or sessionStorage, where any script on the page can read it.",
    "If any script on the site is compromised (an XSS bug or a hacked third-party script), the token can be stolen and used to take over the account.",
    "Keep session tokens in cookies that scripts cannot read: `Set-Cookie: session=…; HttpOnly; Secure; SameSite=Lax`. If you must use tokens in JavaScript, keep them in memory, make them short-lived and use a strict CSP.",
    [OWASP.html5Cs, OWASP.sessionCs, cwe(922)],
  ),
  "missing-csrf-token": k(
    "vapt",
    "A form that changes something (for example a profile or settings form) has no anti-forgery token (CSRF token), a secret value that proves the request came from your own page.",
    "Another website could make a logged-in user's browser submit this form without them knowing, for example changing their email address.",
    "Add a CSRF token to every state-changing form and check it on the server (built into Django, Rails, Laravel and ASP.NET; use CSRF middleware in Express). Also set session cookies to `SameSite=Lax` or `Strict`.",
    [OWASP.csrfCs, cwe(352)],
  ),
  "sensitive-data-in-url": k(
    "vapt",
    "Sensitive information such as a password, token, session id or personal data appears in a page address (URL).",
    "Addresses are saved in browser history and server and proxy logs, and sent to other sites in the Referer header, so the secret can leak to many places.",
    "Send sensitive values in the request body (POST) or headers, never in the query string. Use short-lived one-time tokens for links such as password resets, and set `Referrer-Policy: no-referrer` on those pages.",
    [OWASP.restCs, cwe(598)],
  ),
  "password-autocomplete": k(
    "vapt",
    "A password or other sensitive field has an unsuitable `autocomplete` setting: either no hint for password managers, or browser autofill allowed on something that should not be remembered (such as a card security code).",
    "Without the right hint, password managers work poorly and users fall back to weak, reused passwords; a remembered sensitive value can be seen by the next person on a shared computer.",
    "Use `autocomplete=\"current-password\"` on login password fields and `autocomplete=\"new-password\"` on sign-up and change-password fields, so password managers work properly. Use `autocomplete=\"one-time-code\"` for one-time codes and `autocomplete=\"off\"` for values such as card security codes.",
    [mdn("Web/HTML/Attributes/autocomplete"), OWASP.authCs],
  ),
  "api-no-auth": k(
    "vapt",
    "An API address (one of the behind-the-scenes data requests) answered with data even when the request was sent without being logged in.",
    "If that data is meant to be private, anyone on the internet can read it directly, without an account.",
    "Require authentication on every API route that returns non-public data and check on the server that the user may see that specific record (authorisation). Apply it centrally with middleware so new routes are protected by default.",
    [OWASP.apiAuth, OWASP.access, cwe(306)],
  ),

  // ---------------------------------------------------------------- stability
  "js-exception": k(
    "stability",
    "A script on the page crashed with an error that nothing handled (an uncaught JavaScript exception).",
    "Whatever that script was doing stops working: buttons may not respond, data may not load, and users may not see anything wrong until they are stuck.",
    "Open the browser console, find the error message and file/line, and fix the cause (often a missing value: guard with checks such as `if (data?.items)`). Add error monitoring (Sentry or similar) to see these in production.",
    [mdn("Web/API/Window/error_event"), cwe(248)],
  ),
  "console-error": k(
    "stability",
    "The page logged an error in the browser's developer console. Visitors do not see these, but they point to something that went wrong behind the scenes.",
    "Often a feature quietly fails (a widget that does not load, a request that fails); the noise also hides new, serious errors.",
    "Read the message in the browser console, fix the cause, and keep the console clean so new errors stand out.",
    ["https://developer.chrome.com/docs/devtools/console", mdn("Web/API/console/error_static")],
  ),
  "server-error": k(
    "stability",
    "A request to the server failed with a server error (a 5xx status such as 500 Internal Server Error). Something broke on the server side.",
    "The page or feature does not work for users; repeated server errors usually mean a bug or an overloaded system.",
    "Look up the request in the server logs at the time shown, fix the underlying bug, and return friendly error messages. Add monitoring and alerts on 5xx rates.",
    [mdn("Web/HTTP/Status/500"), OWASP.errorCs],
  ),
  "server-error-page": k(
    "stability",
    "A page showed a server error screen (such as \"500 Internal Server Error\" or \"Something went wrong\") instead of its content.",
    "Visitors cannot use that page at all and may lose trust in the site.",
    "Use the steps below to reproduce, check the server logs for the matching error and fix it. Make sure your error page is friendly and offers a way back.",
    [mdn("Web/HTTP/Status/500"), OWASP.errorCs],
  ),
  "request-failed": k(
    "stability",
    "A request the page made (for data, an image or a script) failed: an error status (4xx/5xx), a network failure or a blocked request.",
    "Part of the page may be missing or a feature may not work, often without any message to the user.",
    "In the browser's Network tab, find the failing request and its status. Fix the URL, permissions or server error, and show a message or retry when the request can legitimately fail.",
    [mdn("Web/HTTP/Status"), "https://developer.chrome.com/docs/devtools/network"],
  ),
  "page-hung": k(
    "stability",
    "The page stopped responding: it did not react to input or finish loading for a long time (it \"froze\").",
    "Users cannot do anything and usually close the tab; the browser may offer to stop the page.",
    "Profile the page in the browser's Performance panel to find long-running scripts (endless loops, very large lists, heavy work on the main thread). Break the work into smaller pieces, paginate or virtualise long lists, or move work to a Web Worker.",
    ["https://web.dev/articles/optimize-long-tasks", "https://web.dev/articles/inp"],
  ),
  "blank-page": k(
    "stability",
    "The page appeared empty: no visible text and no controls. Often a script failed before it could draw the page (the \"white screen\").",
    "Visitors see nothing and cannot continue.",
    "Check the browser console for the error that stopped rendering. Add an error boundary (React) or fallback content so a failure shows a message instead of a blank screen, and render key content on the server where possible.",
    [mdn("Web/API/Window/error_event"), "https://react.dev/reference/react/Component#catching-rendering-errors-with-an-error-boundary"],
  ),
  "navigation-failed": k(
    "stability",
    "Moving to a page failed: the page could not be loaded (network error, timeout or the server did not answer).",
    "Visitors cannot reach that page; if it is part of a key journey (checkout, sign-in), the journey breaks.",
    "Open the address directly and check the server and network logs; fix the route, server error or timeout. Make sure links point to existing routes.",
    [mdn("Web/HTTP/Status"), google("crawling-indexing/http-network-errors")],
  ),
  "site-unreachable": k(
    "stability",
    "For a while the whole site did not answer: the connection to the server timed out or was refused, for every page alike. This is one event, so the pages requested meanwhile are not reported one by one.",
    "While the server does not answer nobody can use the site. If the scan's own requests caused it, a small burst of traffic is enough to take the site down. If a firewall or rate limiter blocked the scanner, the results after that point are incomplete.",
    "Check the server's health and logs for the time of the outage (crash, memory, restarts). If a firewall or rate limiter blocked the scan, allow-list the scanning computer for the test. If the server could not cope with the requests, add capacity or limit request bursts gracefully (HTTP 429) instead of dropping connections.",
    [mdn("Web/HTTP/Status/429"), google("crawling-indexing/http-network-errors")],
  ),
  "slow-page": k(
    "stability",
    "The page was still loading seconds after it was opened. The timing is the browser's own: from requesting the address to the page finishing everything on it. The finding splits the server's answer from the rest, because the two have different causes. It is wall-clock time on the computer that ran the scan, so that machine's connection and empty cache are in the number too.",
    "Visitors get impatient and leave: each extra second of loading measurably reduces sign-ups and sales. Search engines also rank slow pages lower.",
    "Confirm it with Lighthouse or PageSpeed Insights first, which measure on a defined connection and device, so the figure does not depend on whoever ran the scan. Then fix the larger half: if the server was slow to answer, look at database queries, API calls and caching on the back end; if the server was quick but the page was not, cut its weight — compress and resize images, serve modern image formats, defer JavaScript, cache static files and put them on a CDN.",
    ["https://web.dev/articles/lcp", "https://web.dev/articles/ttfb", google("appearance/page-experience")],
  ),
  "login-failed": k(
    "stability",
    "The spider could not sign in with the test account that was provided. Either the details are wrong or the sign-in process is broken.",
    "If the details are correct, users cannot log in, which blocks everything behind the login. Either way, pages behind the login could not be tested in this run.",
    "First confirm the test account's username and password by signing in by hand. If they work, check the login page for errors (console, Network tab, server log), and for CAPTCHAs or multi-factor prompts that block automated sign-in on test environments.",
    [OWASP.authCs, OWASP.auth],
  ),
  "stack-trace": k(
    "stability",
    "The page showed a technical error report (a \"stack trace\": the list of program files and lines that led to a crash) to the visitor.",
    "Visitors see confusing technical text, and attackers learn file paths, library names and versions that help them find weaknesses.",
    "Turn off debug output in production (e.g. `NODE_ENV=production`, Django `DEBUG = False`, ASP.NET custom errors on), show a generic error page, and log the details on the server only. Then fix the crash itself.",
    [OWASP.errorCs, cwe(209)],
  ),

  // ---------------------------------------------------------------- accessibility
  "img-no-alt": k(
    "accessibility",
    "Some images have no alternative text (`alt`), the short description screen readers read out for people who cannot see the image.",
    "Blind and low-vision visitors miss the information in those images (or hear a meaningless file name); search engines also understand the page less well.",
    "Add `alt` text describing the image's purpose, e.g. `<img src=\"chart.png\" alt=\"Sales grew 20% in 2026\">`. For purely decorative images use an empty `alt=\"\"` so screen readers skip them.",
    [wcag("non-text-content"), mdn("Web/HTML/Element/img")],
  ),
  "unlabelled-field": k(
    "accessibility",
    "A form field has no label linked to it, so screen readers cannot say what it is for (placeholder text alone does not count).",
    "Screen-reader users hear only \"edit text\" and do not know what to type; everyone loses the hint once they start typing over a placeholder.",
    "Give each field a visible `<label>` linked with `for`/`id`: `<label for=\"email\">Email</label><input id=\"email\" type=\"email\">`. If a visible label is impossible, use `aria-label`.",
    [wcag("labels-or-instructions"), wcag("info-and-relationships")],
  ),
  "low-contrast": k(
    "accessibility",
    "Some text is too faint against its background (low colour contrast), like light grey on white.",
    "People with low vision, older users and anyone using a phone in sunlight struggle to read it.",
    "Make normal text reach a contrast ratio of at least 4.5:1 (3:1 for large text), for example by darkening the text colour. Check colours with the contrast tool in Chrome DevTools or WebAIM's contrast checker.",
    [wcag("contrast-minimum"), "https://webaim.org/resources/contrastchecker/"],
  ),
  "no-focus-outline": k(
    "accessibility",
    "When moving through the page with the Tab key, you cannot see which button or link is selected (the focus outline is hidden).",
    "People who use a keyboard instead of a mouse (including many with motor disabilities) lose track of where they are and cannot use the site.",
    "Do not remove outlines (`outline: none`) without a replacement. Style focus clearly, e.g. `:focus-visible { outline: 2px solid #0b57d0; outline-offset: 2px; }`.",
    [wcag("focus-visible"), mdn("Web/CSS/:focus-visible")],
  ),
  "heading-order": k(
    "accessibility",
    "The page's headings skip levels or are out of order (for example a main heading followed directly by a level-4 heading), like a book's table of contents with missing chapters.",
    "Screen-reader users, who often move around a page by its headings, get a confusing picture of how it is organised; search engines understand the structure less well.",
    "Use one `<h1>` for the page title and then `<h2>`, `<h3>`… in order, without skipping levels. Choose heading levels by structure and change their look with CSS, not by picking a different level.",
    [wcag("info-and-relationships"), mdn("Web/HTML/Element/Heading_Elements")],
  ),
  "missing-lang": k(
    "accessibility",
    "The page does not declare its language (the `lang` attribute on the `<html>` tag).",
    "Screen readers may read the text with the wrong pronunciation, and browsers cannot offer correct translation or hyphenation.",
    "Declare the language on the root element: `<html lang=\"en\">` (or `lang=\"de\"`, `lang=\"hi\"`, …). Mark passages in another language with their own `lang`.",
    [wcag("language-of-page"), mdn("Web/HTML/Global_attributes/lang")],
  ),

  // ---------------------------------------------------------------- layout
  overlap: k(
    "layout",
    "Two parts of the page sit on top of each other: text, buttons or images overlap so that one hides part of the other.",
    "Visitors cannot read the hidden text or click the covered button, and the page looks broken.",
    "Find the overlapping elements in DevTools, then fix the cause: usually fixed heights, absolute positioning or negative margins. Prefer normal flow, flexbox or grid, and test at different screen widths and text sizes.",
    [wcag("reflow"), mdn("Learn/CSS/CSS_layout")],
  ),
  "clipped-text": k(
    "layout",
    "Some text is cut off: it does not fit in its box and the end is hidden (sometimes without the usual \"…\").",
    "Visitors miss information such as button labels, prices or names, especially in translations or with larger text sizes.",
    "Let boxes grow with their content (avoid fixed heights and widths on text containers), allow wrapping, and if you must truncate, show an ellipsis and the full text on hover/focus. Test with longer text and 200% zoom.",
    [wcag("resize-text"), mdn("Web/CSS/text-overflow")],
  ),
  "layout-shift": k(
    "layout",
    "Content jumped around while the page was loading, for example text moving down when an image or banner appeared above it.",
    "Visitors lose their place or click the wrong thing (like an ad instead of a button). Google measures this as Cumulative Layout Shift and ranks unstable pages lower.",
    "Reserve space for images, videos and ads with `width`/`height` attributes or `aspect-ratio`, avoid inserting content above what is already visible, and load fonts with `font-display: swap` plus matching fallback sizes.",
    ["https://web.dev/articles/cls", google("appearance/page-experience")],
  ),

  // ---------------------------------------------------------------- api
  "api-server-error": k(
    "api",
    "One of the site's behind-the-scenes data requests (an API) crashed with a server error (5xx) when the spider sent it slightly unusual input, such as a missing field or a wrong type.",
    "The server does not check its input properly: real users with unusual data will hit errors, and such crashes are often a sign of weaknesses attackers can exploit.",
    "Validate request input at the start of each API handler (with a schema, e.g. zod, Joi, pydantic) and answer bad input with 400 and a clear message instead of crashing. Add tests for missing and wrong-type fields.",
    [OWASP.restCs, OWASP.inputCs, cwe(20)],
  ),
  "api-stack-trace": k(
    "api",
    "An API response included a technical crash report (a stack trace with internal file paths and code details).",
    "It reveals how the system is built, which libraries and versions it uses and where files live, helping attackers plan an attack.",
    "Return generic error bodies in production (for example `{ \"error\": \"Invalid request\" }`) and log the details on the server. Make sure debug mode is off (`NODE_ENV=production`, framework debug flags off).",
    [OWASP.errorCs, cwe(209)],
  ),
  "api-missing": k(
    "api",
    "An API address that the page itself calls returned \"not found\" (404) or \"method not allowed\" (405).",
    "The feature that depends on it does not work, often without a visible message to the user.",
    "Check that the frontend and backend agree on the address and method (a common cause is a deploy where one side is older than the other), and that routing or proxy rules forward the request.",
    [mdn("Web/HTTP/Status/404"), OWASP.restCs],
  ),

  // ---------------------------------------------------------------- ai-review
  judge: k(
    "ai-review",
    "An AI reviewer looked at the page (its screenshot and content) the way a person would and spotted something that looks wrong, such as a broken layout or a confusing error.",
    "Depending on the problem, visitors may be confused, see an unprofessional page or be unable to finish a task. AI review can occasionally be mistaken, so confirm it by eye.",
    "Open the page using the steps below, compare it with the screenshot and the description, and fix the problem if you agree it is one. If it is intended behaviour, note it so future runs can be judged against it.",
    [wcag("info-and-relationships"), "https://www.w3.org/WAI/test-evaluate/preliminary/"],
  ),
  // The WSTG deep-security kinds (v1.2) live in per-area files under knowledge-wstg/; merged in here.
  ...WSTG_KNOWLEDGE,
};

// ---- fallbacks for kinds without an entry ----

const KEYWORD_CATEGORY: [RegExp, Category][] = [
  [/xss|csrf|cors|redirect|inject|sql|traversal|exposed|leak|clickjack/, "vapt"],
  [/https|hsts|csp|tls|cert|cookie-flag/, "https-headers"],
  [/footer|^header-|^missing-header$/, "header-footer"],
  [/header|cache|compress|charset|content-type|disclosure/, "general-headers"],
  [/favicon/, "favicon"],
  [/title|meta-description/, "page-titles"],
  [/link|resource/, "broken-links"],
  [/button|control/, "buttons"],
  [/robots|sitemap|security-txt/, "robots"],
  [/icon/, "icons"],
  [/logo/, "logo"],
  [/policy|terms|privacy/, "policies"],
  [/consent|banner|tracking/, "cookie-banner"],
  [/mobile|viewport|responsive|overflow|tap/, "responsive"],
  [/browser|user-agent/, "browsers"],
  [/form|input|validation/, "input-validation"],
  [/contrast|-alt|label|focus|aria|lang|heading/, "accessibility"],
  [/overlap|clip|shift|layout/, "layout"],
  [/^api-/, "api"],
];

const MODE_CATEGORY: Record<Mode, Category> = {
  explore: "stability",
  functional: "input-validation",
  ui: "layout",
  monkey: "stability",
  api: "api",
  audit: "stability",
  security: "vapt",
};

/** The best category for a kind without an entry: by its name, then by the mode that found it. */
export function guessCategory(kind: string, mode?: Mode): Category {
  for (const [re, cat] of KEYWORD_CATEGORY) if (re.test(kind)) return cat;
  return (mode && MODE_CATEGORY[mode]) || "stability";
}

const GENERIC_REFS: Partial<Record<Category, string[]>> = {
  "https-headers": [OWASP.headersCs, OWASP.secureHeaders],
  "general-headers": [OWASP.headersCs, OWASP.misconfig],
  "input-validation": [OWASP.inputCs],
  vapt: [OWASP.misconfig, OWASP.asvs],
  accessibility: ["https://www.w3.org/WAI/standards-guidelines/wcag/"],
  responsive: [wcag("reflow")],
  layout: [wcag("reflow")],
  api: [OWASP.restCs],
  stability: [OWASP.errorCs],
};

function genericKnowledge(category: Category): Knowledge {
  const d = CATEGORY_DESCRIPTIONS[category];
  return {
    category,
    explanation: `The spider found a problem in the area "${CATEGORY_NAMES[category]}". This area covers: ${d.charAt(0).toLowerCase()}${d.slice(1)} The details above describe exactly what was seen.`,
    impact: "Depending on where it occurs, this can confuse visitors, stop them completing a task or weaken the site's security. The severity shown on this finding is the spider's estimate.",
    remediation: "Reproduce the problem with the steps to reproduce, use the details and screenshot to find its cause, fix it, and run the spider again to confirm the fix.",
    references: GENERIC_REFS[category] ?? [OWASP.misconfig],
  };
}

/** The entry for a kind; a generic, still non-empty entry for an unknown kind (category guessed from its name/mode). */
export function knowledgeFor(kind: string, mode?: Mode): Knowledge {
  return Object.hasOwn(KNOWLEDGE, kind) ? KNOWLEDGE[kind]! : genericKnowledge(guessCategory(kind, mode));
}

/** Fills category, explanation, impact, remediation and references from the knowledge base (keeps any already set). */
export function enrichFinding<T extends Finding>(f: T): T {
  const k = knowledgeFor(f.kind, f.mode);
  const keep = (v: string | undefined, d: string) => (v && v.trim() ? v : d);
  return {
    ...f,
    category: f.category ?? k.category,
    explanation: keep(f.explanation, k.explanation),
    impact: keep(f.impact, k.impact),
    remediation: keep(f.remediation, k.remediation),
    references: f.references && f.references.length ? f.references : k.references,
  };
}

/** The category of a finding: its own, else from the knowledge base (for findings stored before categories existed). */
export function categoryOf(f: Pick<Finding, "kind" | "mode" | "category">): Category {
  return f.category ?? knowledgeFor(f.kind, f.mode).category;
}

/** Which of the 16 checks each mode runs (or feeds); used for records stored before `RunRecord.checks` existed. */
export const CHECKS_BY_MODE: Record<Mode, CheckId[]> = {
  explore: ["broken-links", "buttons"],
  functional: ["input-validation"],
  ui: ["responsive"],
  monkey: [],
  api: [],
  audit: ["https-headers", "general-headers", "favicon", "page-titles", "broken-links", "buttons", "robots", "icons", "logo", "policies", "cookie-banner", "header-footer", "responsive", "browsers"],
  security: ["input-validation", "vapt"],
};

/** The 16 checks' outcome: `ran` lists the checks that executed; a check with findings is "issues". */
export function buildChecks(findings: Finding[], ran: Iterable<CheckId>, notes: Partial<Record<CheckId, string>> = {}, partial: Iterable<CheckId> = []): CheckResult[] {
  const partialSet = new Set(partial);
  const ranSet = new Set(ran);
  const counts = new Map<Category, number>();
  for (const f of findings) {
    const c = categoryOf(f);
    counts.set(c, (counts.get(c) ?? 0) + 1);
  }
  return CHECKS.map(({ id, name }) => {
    const n = counts.get(id) ?? 0;
    const status: CheckResult["status"] = n > 0 ? "issues" : partialSet.has(id) ? "partial" : ranSet.has(id) ? "passed" : "not-run";
    const note = notes[id];
    return note ? { id, name, status, findings: n, note } : { id, name, status, findings: n };
  });
}
