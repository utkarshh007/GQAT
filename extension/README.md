# Netras Spider: Chrome extension

An AI QA tester for any web application. Open your app, click the spider in the toolbar, choose what to test and
watch it work in the side panel. It explores every reachable page, tests forms with good and bad data, checks the UI at
desktop, tablet and phone sizes, runs seeded chaos (monkey) testing and replays your app's API calls with bad input.
Every finding comes with steps to reproduce and a screenshot, and every run produces a downloadable HTML and JSON
report.

The contract with the Netras service is in [`../ARCHITECTURE.md`](../ARCHITECTURE.md).

## Install (load unpacked)

```sh
cd extension
npm install
npm run build        # writes the unpacked extension to dist/
```

1. Open `chrome://extensions` and switch on **Developer mode**.
2. Click **Load unpacked** and choose `extension/dist`.
3. Pin **Netras Spider** to the toolbar. Clicking the icon opens and closes the side panel ("Toggle Netras Spider").

Requires Chrome 116 or later.

## Use

1. Open the application you want to test in a tab and click the spider. The side panel opens.
2. **Run** tab:
   - **Scope**: the origins the spider may visit, one per line. It is pre-filled with the current tab's origin. The
     spider never navigates outside it (links elsewhere are recorded, not followed) and never replays requests to
     other origins. `https://*.example.com` covers subdomains; `https://example.com/app` limits it to a path.
   - **Test modes**: Exploratory QA, Functional, UI/UX, Monkey, Component + API (see below).
   - **Time budget** in minutes, and the **monkey seed** (the same seed replays the same chaos).
   - **Safety level** (see Safety).
   - **Test accounts** (optional): role, login page URL, username and password. Functional mode signs in with each
     and repeats its tests as that role.
   - **Start testing**. Chrome asks once for access to the scope's sites (only those), then shows its standard
     "started debugging this browser" banner while the run is active.
3. **Live** tab: state, elapsed time, actions, pages, current mode, counts by severity, the live log and the findings
   list. Expand a finding for details, steps to reproduce and its screenshot. **Stop** ends the run immediately and
   still saves the report.
4. **Reports** tab: every finished run (kept in `chrome.storage.local`, newest 25). Download the HTML report (a
   single self-contained file: executive summary, counts by severity and mode, coverage, every finding with steps and
   screenshot) or the JSON export, or delete it.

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
  - **Full**: everything, for a dedicated test environment. You must type the scope's origin to confirm.
- `confirm()` dialogs are dismissed (except at Full); new tabs the page opens are closed.
- The panel warns when the scope looks like production (no "test", "staging", "dev", "qa", "uat", "localhost"…).
- **Passwords** are only typed into the login page of a configured test account, never anywhere else, never into
  monkey input, never written to reports or logs and never sent to the Netras service. Page text sent to the
  service is truncated to 4,000 characters, with configured passwords and card-like numbers removed.
- Everything skipped for safety is listed in the report under "Skipped for safety".

## Offline mode and the Netras service

The spider's "brain" chooses the next action when exploring freely, judges whether a page looks broken and writes the
report's executive summary.

- **Offline (default without a licence)**: a built-in rule brain does all three locally. Nothing leaves the browser.
  Tick **Offline mode** in Settings to force it even with a licence key.
- **Netras service**: in **Settings**, set the service URL (default `https://api.netras.example`) and your licence key,
  then **Save**. **Test connection** calls `GET /v1/me` and shows your plan, this month's usage and limits. The key
  is stored only in this browser (`chrome.storage.local`) and is sent only to that URL as `Authorization: Bearer …`.

During a run the extension calls `POST /v1/decide`, `/v1/judge` (with a screenshot, at most 1280 px wide) and
`/v1/report` (findings without screenshots). If the service is unreachable or refuses, the run continues with the
built-in rules and the log says why: 401 (licence invalid or revoked) and 402 (plan limit) and 403 (extension not
allowed) switch to local rules for the rest of the run; 429 backs off for the `Retry-After` time; other errors fall
back per call.

To try it locally: `cd ../server && npm install && npm run issue-licence -- "Me" trial && npm start`, then use
`http://127.0.0.1:8787` as the service URL.

## Develop

```sh
npm run build       # bundle into dist/ (esbuild)
npm run watch       # rebuild on change; reload the extension in chrome://extensions
npm run typecheck   # tsc --noEmit
npm test            # unit tests (node:test): risky controls, scope, digest, inputs, de-duplication, reports, brain
npm run e2e         # builds, launches Chrome with the extension against ../demo-app, asserts the planted defects
npm run icons       # redraw icons/ (red spider on white, 16/32/48/128 px)
npm run zip         # builds and writes netras-spider-<version>.zip for the Chrome Web Store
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
button, the "Sign out" link and the external link were never used. When `../server` is installed it also starts a
local Netras service with a test licence, runs a short explore with it and checks the service metered the run and
its decide/judge calls. Options: `E2E_MINUTES`, `E2E_MODES`, `DEMO_PORT`, `E2E_SKIP_SERVICE=1`. The report is written
to `../docs/e2e/` and panel screenshots to `../docs/screenshots/`.

## Packaging

`npm run zip` produces `netras-spider-<version>.zip` (the contents of `dist/`) ready to upload to the Chrome Web Store
developer dashboard. Bump `version` in `manifest.json` first. Permissions requested at install: `sidePanel`,
`debugger`, `storage`, `activeTab`, `scripting`, `tabs`. Site access is optional and requested at run time for the
scope only.
