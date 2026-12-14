# GQAT: Chrome extension

An AI QA tester for any web application. Open your app, click GQAT in the toolbar, choose what to test and
watch it work in the side panel. It explores every reachable page, tests forms with good and bad data, checks the UI at
desktop, tablet and phone sizes, runs seeded chaos (monkey) testing and replays your app's API calls with bad input.
Every finding comes with steps to reproduce and a screenshot, and every run produces a report to download as HTML or
PDF.

The contract with the GQAT server is in [`../ARCHITECTURE.md`](../ARCHITECTURE.md).

## Install (load unpacked)

```sh
cd extension
npm install
npm run build        # writes the unpacked extension to dist/
```

1. Open your browser's extensions page (table below) and switch on **Developer mode**.
2. Click **Load unpacked** and choose `extension/dist`.
3. Pin **GQAT** to the toolbar. Clicking the icon opens GQAT.

### Supported browsers

GQAT drives the tested tab through the browser's DevTools protocol (the `debugger` extension API), which every
Chromium-based browser provides. Version 116 or later of the browser's Chromium engine is needed.

| Browser | Extensions page | Where GQAT opens | Store |
|---|---|---|---|
| Google Chrome | `chrome://extensions` | Side panel | Chrome Web Store |
| Microsoft Edge | `edge://extensions` | Side panel | Microsoft Edge Add-ons |
| Brave | `brave://extensions` | Side panel | Chrome Web Store |
| Vivaldi | `vivaldi://extensions` | Side panel | Chrome Web Store |
| Opera, Opera GX | `opera://extensions` | Its own window, next to the tab | Opera Add-ons, or Chrome Web Store |
| Arc and other Chromium browsers | the browser's extensions page | Side panel if the browser has one, otherwise its own window | Chrome Web Store |

In browsers without a side panel, clicking the icon opens GQAT in a small window tied to the tab it was clicked
on; clicking again brings that window to the front.

**Firefox and Safari are not supported.** Neither lets extensions use the DevTools protocol, which GQAT needs to
click, type, capture network traffic and take evidence screenshots in the tested tab. To test a site that targets
Firefox or Safari users, run GQAT from any Chromium browser; the findings (forms, accessibility, security
headers, APIs) don't depend on the browser.

## Account and plans

Scanning needs a GQAT account (the same account as the Ops Portal; see `server/PORTAL.md`).

- **Sign in / Create account** appear when the panel opens signed out. Under **Server**, set the GQAT server
  address (https; plain http only for a server on this computer). New accounts get the **Free** plan: 1 URL scan.
- The **Run** tab shows the plan, the scans left and the expiry date. One run on one target URL is one scan, however
  many pages it visits. Before each run the extension reserves the scan with the server; the server decides whether
  it may start (plan, scans left, expiry, the target), and refusals use no scan.
- Tick **I own this site or have permission to test it** before starting; the first time, this authorizes the site
  for your workspace (recorded in the audit log). Internal and private addresses cannot be scanned.
- When the scans run out or the plan expires, **Start** is disabled and the plans appear (Weekly ₹599, Monthly ₹1,599,
  Yearly ₹9,999 by default; prices and quotas come from the server). **Buy** opens the checkout in a new tab; after
  paying, press **Refresh**. **Open portal** shows the same account in the Ops Portal.
- **Settings** shows the account and **Sign out**. The session is a revocable token kept in the extension's private
  storage; the password is never stored.

## Use

1. Open the application you want to test in a tab and click GQAT. The side panel opens.
2. **Run** tab:
   - **Scope**: the origins GQAT may visit, one per line. It is pre-filled with the current tab's origin. The
     spider never navigates outside it (links elsewhere are recorded, not followed) and never replays requests to
     other origins. `https://*.example.com` covers subdomains; `https://example.com/app` limits it to a path.
   - **Test modes**: Exploratory QA, Functional, UI/UX, Monkey, Component + API, Site audit and Security
     (see below). Site audit and Security are on by default.
   - **Time budget** in minutes, from 15 to 180 (3 hours), and the **monkey seed** (the same seed replays the same chaos).
   - **Safety level** (see Safety).
   - **Test accounts** (optional): role, login page URL, username and password. The run signs in with the first
     account before any mode starts, so every mode tests the pages behind the login, and signs in again if the
     session ends during the run. The login URL can be the site itself: GQAT follows redirects within the scope
     (`/` → `/login?next=…`), tries the usual sign-in addresses, and handles login screens with or without a `<form>`
     and two-step (email, then password) screens. Functional mode then repeats its tests with each other account.
     Passwords are forgotten when the browser closes; a run with an account but no password does not start. If the
     sign-in fails (wrong details, a one-time code or CAPTCHA), the run log and the report say why and the run
     continues with the public pages.
   - **Start testing**. Chrome asks once for access to the scope's sites (only those), then shows its standard
     "started debugging this browser" banner while the run is active.
3. **Recon and the application map**: every run starts by mapping the whole application, read-only (GET requests
   only, nothing is clicked or submitted): links in every page's HTML, robots.txt, sitemaps, routes and API endpoints
   named in the app's JavaScript, an OpenAPI / Swagger description if there is one, and a short list of common hidden
   paths. Each page is checked once: live, behind sign-in, forbidden, not found (soft 404s are recognised), broken or
   redirecting. Pages that are live but that nothing links to are marked **hidden**. The map appears in the Live tab
   with counts, the technology seen and every list. With **Pause after recon to review the map** on (the default),
   the run waits there until you press **Start testing** (or 5 minutes pass; waiting does not use the time budget).
   The test modes then start from the map, hidden pages first, and the report prints it as Appendix G.
4. **Live** tab: state, elapsed time, actions, pages, current mode, counts by severity, the live log and the findings
   list. Expand a finding for its category, details, "What this means" in plain language, steps to reproduce and its
   screenshot; open **Impact and how to fix** for the consequences, the fix and references. **Stop** ends the run
   immediately and still saves the report.
5. **Reports** tab: every finished run (kept in `chrome.storage.local`, newest 25). Download the HTML report (a
   single self-contained file, see [Reading the report](#reading-the-report)) or the same report as a PDF (A4, page
   numbers; printed by the browser, so it opens a background tab for a moment), or delete it.

Runs continue when the side panel is closed. There is one run per tab. If you close the tested tab, or cancel the
debugging banner, the run stops and its report is saved. If the tab wanders outside the scope it is pulled back.

### Test modes

| Mode | What it checks |
|---|---|
| Exploratory QA | Visits every reachable in-scope page, presses every safe button, tab and menu. Uncaught exceptions, console errors, failed requests (4xx/5xx), error screens, dead links, controls that do nothing, slow pages (> 3 s). |
| Functional | Fills each form with valid data, then invalid data (empty required fields, malformed email/URL/phone, text in numbers, boundary numbers, 5,000-character text, special characters). The app should accept the good and refuse the bad with a visible message, and never crash. |
| UI/UX | Each page at 1366×768, 768×1024 and 375×667: horizontal overflow, clipped text, overlapping controls, tap targets under 24×24 px, images without alt, unlabelled fields, unnamed buttons, low contrast, invisible keyboard focus, heading order, missing `lang`/viewport, layout shift. |
| Monkey | Seeded random clicks, garbage input (long text, markup, emoji, RTL, huge/negative numbers), key mashing, double clicks, back/forward/reload, resizes, scrolling; checks after every move that the page still answers and is not blank. |
| Component + API | Records the app's own fetch/XHR calls, then replays each same-origin endpoint with removed or edge-case query parameters, missing fields, wrong types, oversized values, malformed JSON and no cookies. Flags 5xx, leaked stack traces and unauthenticated answers. |
| Site audit | Runs the site checks 1–14 below on every page it reaches: security and general headers, favicon, page titles, broken links, buttons, robots.txt/sitemap/security.txt, icons, logo, policy pages, cookie banner, header/footer, responsiveness and browsers. |
| Security | Input validation and safe vulnerability checks (checks 15–16): reflected markup/XSS, open redirects, exposed sensitive files, directory listing, CORS, clickjacking, SQL error disclosure, CSRF tokens, tokens in storage, sensitive data in URLs, unauthenticated APIs. Stops at proof that a weakness exists; never exploits, guesses passwords or floods the site. TRACE and form payloads run only at Standard or Full, POST/PUT/PATCH API probes only at Full. |

### The 16 site checks

| # | Check | What it looks at |
|---|---|---|
| 1 | HTTPS and security headers | HTTPS and the redirect to it, HSTS, Content Security Policy, frame protection, `nosniff`, Referrer-Policy, Permissions-Policy, COOP, cookie flags, mixed content, TLS version, certificate expiry. |
| 2 | General headers | Server/technology version disclosure, Content-Type and charset, compression, caching of private pages. |
| 3 | Favicon | A favicon is declared and loads. |
| 4 | Page titles | Every page has a title, titles are unique and a sensible length, meta description present. |
| 5 | Broken links | Internal links, external links (status only, at most 50, without cookies) and page resources. |
| 6 | Buttons work | Every safe button is pressed; buttons that do nothing or cause errors. Risky ones are listed as skipped. |
| 7 | robots.txt, sitemap and security.txt | Present, not blocking the whole site, not advertising private paths. |
| 8 | Icons | Icons load; icon-only buttons have an accessible name. |
| 9 | Logo is clickable | A logo is present and links to the home page. |
| 10 | Policy pages | Privacy policy, terms and cookie policy links exist and work. |
| 11 | Cookie banner and consent | A banner is shown when tracking cookies are used, it has a reject option, nothing tracks before consent. |
| 12 | Header and footer alignment | Header and footer present, the same on every page and aligned with the content. |
| 13 | Responsiveness | Phone and tablet sizes: sideways scrolling, viewport tag, tap targets, small text, hidden content. |
| 14 | Browser compatibility | The site visited as Firefox, Safari and Edge (user agent and viewport emulated in Chrome). Finds browser sniffing and blocking, not rendering-engine differences. |
| 15 | Input validation | Forms accept valid data, refuse invalid data with a clear message, limit length, do not crash or echo input unescaped. |
| 16 | Security | The safe vulnerability probes listed under Security above. |

Exploratory QA also feeds checks 5 and 6, Functional feeds 15 and UI/UX feeds 13. A check is **Passed** when it ran
and found nothing, **Issues found** when it has findings, and **Not run** when its mode was not selected (or it could
not run; the report gives the reason).

### Reading the report

The HTML report is one file that opens in any browser, without scripts, and prints cleanly. It contains:

1. **Index**: numbered sections with links, a row per finding category (count and severity mix), and a findings
   index (number, severity, title, category, page) where every row links to the finding.
2. **Executive summary** in plain language, security issues first.
3. **Results at a glance**: counts by severity, findings by test mode, coverage.
4. **The 16 checks** with their status (Passed / Issues found / Not run), number of findings and a note.
5. **Findings by category**: each finding shows *What we found* (details and page), *What this means* (plain
   language, for anyone), *Impact* (what can go wrong), *How to fix* (concrete steps for the developer, with example
   configuration), *Steps to reproduce*, *References* (OWASP, CWE, MDN, WCAG, Google) and a screenshot.
6. **Appendices**: button coverage, pages visited, endpoints, and how to read the severity scale:
   **Critical**: fix now; **Major**: fix before release; **Minor**: fix soon; **Info**: good to know.

All input is real browser input through the Chrome DevTools Protocol (`Input.dispatchMouseEvent`,
`Input.dispatchKeyEvent`, `Input.insertText`); the page is read with `Runtime.evaluate`, errors come from
`Runtime.exceptionThrown`/`Log.entryAdded`, requests from the `Network` domain, screenshots from
`Page.captureScreenshot` (JPEG, at most 800 px wide), sizes from `Emulation.setDeviceMetricsOverride`.

## Safety

Always on, whatever the brain suggests:

- **Scope.** Main-frame navigations outside the scope are blocked at the network layer (`Fetch` interception) and
  recorded; out-of-scope links are never followed; API replay is same-origin and in scope only.
- **Safety levels** (default **Safe**):
  - **Safe**: never presses controls whose text, ARIA label, title, name, URL or surrounding dialog/form suggests
    deleting, paying, ordering, sending, signing out or changing account security; does not submit POST forms (it
    checks their browser validation only); replays only GET requests. As a safety net, the page's own non-GET
    requests are blocked too.
  - **Standard**: may submit forms and replay POST/PUT/PATCH; never DELETE, never payment-like endpoints, never sign
    out or change security settings.
  - **Full**: everything, for a dedicated test environment. You must type the scope's origin to confirm. Security
    mode also looks wider at Full: up to 40 pages and 4× as many discovered parameters per test.
- At every level the crawler never follows sign-out links, so a signed-in run stays signed in.
- The report's appendix includes the run log: what was tested, skipped or not finished, and why.
- `confirm()` dialogs are dismissed (except at Full); new tabs the page opens are closed.
- The panel warns when the scope looks like production (no "test", "staging", "dev", "qa", "uat", "localhost"…).
- **Passwords** are only typed into the login page of a configured test account, never anywhere else, never into
  monkey input, never written to reports or logs and never sent to the GQAT server. Page text sent to the
  service is truncated to 4,000 characters, with configured passwords and card-like numbers removed.
- Everything skipped for safety is listed in the report under "Skipped for safety".

## Offline mode and the GQAT server

GQAT's "brain" chooses the next action when exploring freely, judges whether a page looks broken and writes the
report's executive summary.

- **Offline (default without a key)**: a built-in rule brain does all three locally. Nothing leaves the browser.
  Tick **Offline mode** in Settings to force it even with a key set.
- **Your own Anthropic key**: in **Settings**, paste an Anthropic API key (`sk-ant-…`, from console.anthropic.com →
  API Keys), choose a Claude model, press **Test key** (it looks the model up, spending no tokens), then **Save**. The
  extension then calls the Anthropic Messages API itself, from this browser: the key and the page never pass through
  the GQAT server, and usage is billed to that Anthropic account. It uses the service's prompts and safety checks,
  and removes secrets from page content before sending it (`engine/privacy.ts`). This takes priority over the GQAT
  server's AI. A key Anthropic refuses, or an account out of credit, puts the rest of the run on the built-in rules, and the
  log says why.

What an AI brain (your key or the service) does in a scan: in **Exploratory QA** it reviews every page and chooses
actions; in **Security** it first leads GQAT to pages that take input (following links and opening in-scope
addresses only; the probes do all typing and submitting), so the probes test more of the site; with your own key it
also gives each security finding a second opinion after the scan — *Confirmed*, *Likely* or *Doubtful — check by
hand* — judged from the recorded evidence and shown on the finding in the report. The review never adds, removes or
re-grades a finding. It always writes the executive summary. The other modes run built-in checks.
- **GQAT server's AI (default when signed in)**: without an Anthropic key, scans use the AI on the GQAT server you
  signed in to. There is no licence key: the extension sends the signed-in account's session token as
  `Authorization: Bearer …`. The token is kept only in this browser (`chrome.storage.local`) and sent only to that
  server.

During a run the extension calls `POST /v1/decide`, `/v1/judge` (with a screenshot, at most 1280 px wide) and
`/v1/report` (findings without screenshots). If the server is unreachable or refuses, the run continues with the
built-in rules and the log says why: 401 (signed out, sign in again) and 402 (monthly AI ceiling) and 403
(extension not allowed) switch to local rules for the rest of the run, 429 backs off for the `Retry-After` time,
other errors fall back per call.

To try it locally: `cd ../server && npm install && npm start`, then sign up in the extension with
`http://127.0.0.1:8787` as the server address.

## Develop

```sh
npm run build       # bundle into dist/ (esbuild)
npm run watch       # rebuild on change; reload the extension in chrome://extensions
npm run typecheck   # tsc --noEmit
npm test            # unit tests (node:test): risky controls, scope, digest, inputs, de-duplication, reports, brain
npm run e2e         # builds, launches Chrome with the extension against ../demo-app, asserts the planted defects
npm run icons       # redraw icons/ and the logo from the GQAT goat (icons/gqat-source.webp)
npm run zip         # builds and writes gqat-<version>.zip for the Chrome Web Store
```

Layout: `src/background.ts` (service worker: runs, `chrome.debugger`, reports), `src/engine/` (session, CDP actions,
the five modes in `modes/`, risk rules, digest, inputs, outcome judging, de-duplication, reports, brain),
`src/panel/` (side panel), `src/shared/types.ts` (the shared contract).

### End-to-end test

`npm run e2e` starts the demo shop (`../demo-app`, port 4517), launches Chrome with a fresh temporary profile
(headless; `HEADED=1` for a window), loads `dist/` with the DevTools `Extensions.loadUnpacked` command (branded Chrome
ignores `--load-extension` since version 137), starts a 4-minute offline run from the extension's own panel page with
all five modes at the Standard level and a test account, and asserts that it finds at least 8 of the 10 planted
defects, that every finding has steps, that the password never appears in the report, and that the "Delete account"
button, the "Sign out" link and the external link were never used. It also runs a short explore and security scan as the signed-in test account and
checks that the GQAT server's AI answered every decide, judge and report call. Options: `E2E_MINUTES`, `E2E_MODES`, `DEMO_PORT`, `E2E_SKIP_SERVICE=1`. The report is written
to `../docs/e2e/` and panel screenshots to `../docs/screenshots/`.

## Packaging

`npm run zip` produces `gqat-<version>.zip` (the contents of `dist/`) ready to upload to the Chrome Web Store
developer dashboard, Microsoft Edge Add-ons (Partner Center) and Opera Add-ons: the same zip works for all three. Bump `version` in `manifest.json` first. Permissions requested at install: `sidePanel`,
`debugger`, `storage`, `tabs`. Site access is optional and requested at run time for the
scope only.
