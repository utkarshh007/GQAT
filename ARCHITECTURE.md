# GQAT — architecture (v1)

An AI QA tester for any web application, shipped as a **Chrome extension** with a toolbar toggle (like Gemini's).
A QA engineer opens their app, clicks the GQAT icon, signs in, picks what to test, and watches it work in a side
panel. The "brain" runs on the **GQAT server**, which holds the AI key, signs in each user with their GQAT account
and meters usage per account.

```
GQAT/
  extension/          Chrome extension, Manifest V3, plain TypeScript built with esbuild (no framework)
    manifest.json
    src/background.ts   service worker: toggle, runs, chrome.debugger (CDP) control of the tested tab
    src/engine/         the tester: explore, functional, ui, monkey, api (component + API checks)
    src/panel/          side panel UI (start/stop, live findings, settings, reports)
    src/shared/         types and messages shared by the parts above (the contract in this file)
  server/             GQAT server: Node + TypeScript, HTTP API, SQLite for accounts, the portal and usage
    src/index.ts        HTTP server (node:http, no framework)
    src/brain.ts        calls Claude (Anthropic Messages API); a rule-based fallback when no key is set
    src/store.ts        the database, per-account AI usage metering, rate limits
    src/portal/         accounts, sessions, plans, the operations portal
  docs/               user guide, privacy and safety notes
```

## How a run works

1. The tester opens their app and clicks GQAT icon. The side panel opens.
2. They set the **scope**: the origin(s) GQAT may visit (pre-filled with the current tab's origin; it never
   leaves them), the **test modes** to run, a time budget, optional **test accounts** (role name, username, password,
   login URL), and the **safety level**.
3. Start: the background worker attaches `chrome.debugger` to that tab (Chrome shows its standard "is debugging this
   browser" banner) and runs the engine. Every action is a real CDP input event; the engine reads the page through
   CDP (`Runtime`, `DOM`, `Page`, `Network`, `Log`).
4. **Recon** (always first, up to 20% of the budget, between 20 s and 2 min): the engine maps the whole application
   with read-only GET requests, never a click or a submit. It reads the start page as rendered, follows links through
   the raw HTML of every page it finds, reads robots.txt and the sitemaps, pulls routes and API endpoints out of the
   application's own JavaScript, looks for an OpenAPI / Swagger description and checks a short list of common hidden
   paths. Every candidate gets one GET, classified as live, behind sign-in, forbidden, not found (soft 404s
   included, measured against the answer for a path that cannot exist), broken or redirecting. A live page that
   nothing links to is **hidden**. With a test account, live pages are also checked signed out. The result is the
   application map (`SurfaceMap` in `shared/types.ts`, built by `engine/recon.ts`).
5. **Review**: unless the tester turned it off, the run pauses with the map in the Live tab until they press Start
   testing (5 minutes at most; the pause is not counted against the time budget).
6. The test modes run from the map: hidden pages are queued first, then the other live pages, and GET endpoints recon
   found answering are added to the ones API mode replays.
7. Findings stream to the side panel. Stop (or the time budget) ends the run; the report is kept in
   `chrome.storage.local` and can be downloaded as HTML and JSON.

## Test modes

| Mode | What it does |
|---|---|
| `explore` (QA) | Visits every reachable page in scope, presses every safe control, opens tabs, menus and dialogs; records crashes, console errors, failed requests (4xx/5xx), error screens, dead links, controls that do nothing, slow pages. A control is pressed once per page for the whole run, recognised by its label (element ids change on every read; both states of a toggle such as "Collapse/Expand sidebar" count as one), and the goal-directed phase ends after 12 actions in a row that reach no new page, so the next mode gets the time. |
| `functional` | Finds forms and flows; fills them with valid data, then invalid data (empty, too long, wrong format, boundary numbers), and checks the app accepts the good and refuses the bad with a visible message. Logs in with each test account and re-runs as that role. |
| `ui` (UI/UX) | Per page, at desktop, tablet and phone sizes: horizontal overflow, overlapping or clipped text, small tap targets, images without alt text, unlabelled fields and buttons, low contrast, missing focus outlines, heading order, layout shift. |
| `monkey` | Seeded chaos: random clicks, garbage input (very long text, markup, emoji, RTL text, huge/negative numbers), key mashing, double clicks, back/forward/reload, resizes. Checks the page stays alive after every action. Repeatable by seed. |
| `api` (component + API) | Records every fetch/XHR the app makes (Network domain), then for each endpoint replays variations — missing fields, wrong types, oversized values, no credentials — and checks status codes, error shapes and that nothing returns 5xx or leaks stack traces. Only same-origin, only in scope, never for methods the safety level forbids. |

## Safety (always on)

- **Scope**: the engine only navigates to and replays requests for origins in scope. Links elsewhere are recorded,
  never followed.
- **Safety level** (default `safe`):
  - `safe`: never presses controls whose text or context suggests deleting, paying, sending, submitting orders,
    signing out, or changing account security; replays only GET requests.
  - `standard`: may submit forms and replay POST/PUT/PATCH, never DELETE or anything payment-like.
  - `full`: everything, for a dedicated test environment. Requires typing the origin to confirm.
- The panel warns when the scope looks like production (no "test", "staging", "dev", "qa", "uat", "localhost").
- Passwords are only typed into the login form of a configured test account; they are never sent to the GQAT
  service. Page text sent to the brain is truncated and has values of password/credit-card-like fields removed.

## The GQAT server API (the brain)

All requests: `POST`, JSON, header `Authorization: Bearer <account session token>` (the `sne_…` token the extension
gets when the user signs in, see server/PORTAL.md). There are no licence keys. Responses JSON. Errors:
`{ "error": string }` with 401 (not signed in), 402 (monthly AI ceiling reached), 429 (rate limit), 400 (bad input).

- `POST /v1/decide` — choose the next action.
  Request: `{ runId, mode, goal, page: PageDigest, history: ActionSummary[] (last 20), budget: { secondsLeft }, safety: SafetyLevel, scope: string[] }`
  Response: `{ action: Action, reason: string }`. The service re-checks the action against `safety` and `scope` and
  substitutes a rule-based action if it breaks them.
- `POST /v1/judge` — does this page look broken? Request: `{ runId, page: PageDigest, screenshot?: base64 JPEG (max
  1280px wide), expectation?: string }` Response: `{ issues: { severity, title, detail }[] }`
- `POST /v1/report` — write the executive summary. Request: `{ runId, findings: Finding[] (max 200, **without**
  `screenshot`), stats: Record<string, number | string | boolean> (max 100 entries) }` Response: `{ summary: string }`
- `GET /health` — `{ ok, version, brain: "claude" | "rules" }` (no sign-in needed).

Unknown fields are rejected with 400 naming the field, so the extension sends exactly these shapes. Other statuses:
403 (origin not an allowed extension), 413 (body over 2 MB), 415 (not JSON). A screenshot may be raw base64 or a
`data:image/jpeg;base64,` URL, at most 1280 px wide.

Without an Anthropic key configured, the service uses a deterministic rule-based brain, so it is testable offline.

## Shared types (extension/src/shared/types.ts is the source of truth)

```ts
type Mode = "explore" | "functional" | "ui" | "monkey" | "api" | "audit" | "security";
type Severity = "critical" | "major" | "minor" | "info";
type SafetyLevel = "safe" | "standard" | "full";

type Control = { id: string; role: string; text: string; tag: string; href?: string; inputType?: string; risky: boolean; box: { x: number; y: number; w: number; h: number } };
type PageDigest = { url: string; title: string; text: string /* visible text, max 4000 chars */; controls: Control[] /* max 120 */; forms: { id: string; fields: { id: string; label: string; type: string; required: boolean }[] }[]; errors: string[] };

type Action =
  | { kind: "click"; target: string }
  | { kind: "type"; target: string; text: string }
  | { kind: "select"; target: string; value: string }
  | { kind: "navigate"; url: string }
  | { kind: "key"; key: string }
  | { kind: "back" } | { kind: "reload" } | { kind: "resize"; width: number; height: number }
  | { kind: "submit"; formId: string } | { kind: "done" };

type ActionSummary = { action: string /* e.g. "click c4 “Pricing”" */; url?: string; outcome?: string /* "ok", "navigated", "error: …" */; at?: string };

type Finding = { id: string; mode: Mode; severity: Severity; kind: string; title: string; detail: string; url: string; at: string; steps: string[] /* how to reproduce */; screenshot?: string /* data URL */ };

type RunConfig = { scope: string[]; modes: Mode[]; minutes: number; safety: SafetyLevel; accounts: { role: string; loginUrl: string; username: string; password: string }[]; seed: number };
type RunStatus = { state: "idle" | "running" | "stopping" | "done"; startedAt?: string; actions: number; pages: number; findings: Finding[]; currentMode?: Mode; log: string[] };
```

Messages between panel and background (chrome.runtime): `{ type: "start", config, tabId? }`, `{ type: "stop", tabId? }`,
`{ type: "status", tabId? }` → `RunStatus`, `{ type: "screenshot", tabId?, findingId }` → data URL, and broadcast
`{ type: "update", status }`. `tabId` ties a run to the tab being tested (default: the active tab); live updates
send findings without screenshot data, which the panel fetches on demand. Stored reports and the JSON export keep
statistics nested (by severity, by mode); they are flattened only for `/v1/report`. History entries are capped at
1,000 characters each.

## v1.1: site audit, security (VAPT) and the explained report

Two more modes (`Mode` gains `"audit" | "security"`, both on by default in the panel):

| Mode | Checks (`CheckId`) |
|---|---|
| `audit` | `https-headers`, `general-headers`, `favicon`, `page-titles`, `broken-links`, `buttons`, `robots`, `icons`, `logo`, `policies`, `cookie-banner`, `header-footer`, `responsive`, `browsers` |
| `security` | `input-validation`, `vapt` |

`explore`, `functional` and `ui` also feed `broken-links`/`buttons`, `input-validation` and `responsive`.

### Finding fields added

`category?: Category`, `explanation?`, `impact?`, `remediation?`, `references?: string[]`. The engine fills them
from the knowledge base (`extension/src/engine/knowledge.ts`, `enrichFinding`) when the finding is made, so the live
panel, stored reports, JSON export and `/v1/report` all carry them. `Category = CheckId | "stability" |
"accessibility" | "layout" | "api" | "ai-review"`. The service accepts these optional fields (`explanation`,
`impact`, `remediation` up to 4,000 chars each; `references` up to 10 URLs).

`RunRecord` gains `checks: CheckResult[]` (all 16, in `CHECKS` order: `passed` | `issues` | `not-run`, with a count
and an optional note) and `coverage.buttons: ButtonResult[]` (every button GQAT pressed or skipped, and what
happened).

### Finding kinds (the fixed catalogue; every kind has a knowledge-base entry, enforced by a unit test)

| Category | Kinds |
|---|---|
| `https-headers` | `not-https`, `no-https-redirect`, `missing-hsts`, `weak-hsts`, `missing-csp`, `weak-csp`, `missing-frame-protection`, `missing-nosniff`, `missing-referrer-policy`, `missing-permissions-policy`, `missing-coop`, `insecure-cookie`, `mixed-content`, `weak-tls`, `certificate-expiring` |
| `general-headers` | `server-version-disclosure`, `powered-by-disclosure`, `missing-content-type`, `missing-charset`, `no-compression`, `sensitive-page-cached` |
| `favicon` | `missing-favicon`, `broken-favicon` |
| `page-titles` | `missing-title`, `duplicate-title`, `title-length`, `missing-meta-description` |
| `broken-links` | `dead-link`, `broken-external-link`, `broken-resource` |
| `buttons` | `dead-control`, `button-error` |
| `robots` | `missing-robots-txt`, `robots-blocks-all`, `robots-reveals-paths`, `missing-sitemap`, `missing-security-txt` |
| `icons` | `broken-icon`, `unnamed-control` |
| `logo` | `missing-logo`, `logo-not-clickable`, `logo-wrong-link` |
| `policies` | `missing-privacy-policy`, `missing-terms`, `missing-cookie-policy`, `broken-policy-link` |
| `cookie-banner` | `missing-cookie-banner`, `no-reject-option`, `tracking-before-consent` |
| `header-footer` | `missing-header`, `missing-footer`, `header-inconsistent`, `footer-inconsistent`, `header-footer-misaligned` |
| `responsive` | `horizontal-overflow`, `no-viewport-meta`, `small-tap-target`, `small-text`, `content-hidden-on-mobile` |
| `browsers` | `browser-difference`, `browser-blocked` |
| `input-validation` | `form-accepts-invalid`, `form-rejects-valid`, `form-validation-missing`, `form-crash`, `input-reflected-unescaped`, `input-server-error`, `no-length-limit` |
| `vapt` | `clickjacking`, `cors-misconfig`, `reflected-xss`, `open-redirect`, `exposed-sensitive-file`, `directory-listing`, `trace-enabled`, `sql-error-disclosure`, `insecure-form-action`, `token-in-storage`, `missing-csrf-token`, `sensitive-data-in-url`, `password-autocomplete`, `api-no-auth` |
| `stability` | `js-exception`, `console-error`, `server-error`, `server-error-page`, `request-failed`, `page-hung`, `blank-page`, `navigation-failed`, `slow-page`, `login-failed`, `stack-trace`, `site-unreachable` |
| `accessibility` | `img-no-alt`, `unlabelled-field`, `low-contrast`, `no-focus-outline`, `heading-order`, `missing-lang` |
| `layout` | `overlap`, `clipped-text`, `layout-shift` |
| `api` | `api-server-error`, `api-stack-trace`, `api-missing` |
| `ai-review` | `judge` |

### Safety rules for the new checks

- Everything is scoped: probes go only to origins in scope. External links are checked by status only (HEAD, then
  GET if HEAD is refused), without cookies, at most 50 per run, never followed in the tab.
- `safe` (default): passive reading of response headers, cookies, TLS details and the DOM of pages already visited;
  GET requests for `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/favicon.ico` and a fixed list of at
  most 12 well-known sensitive paths (`/.git/config`, `/.env`, `/backup.zip`, …); GET probes that put a harmless
  marker (`nsp<"'>…`) or a single quote into existing query parameters; open-redirect probes only on parameters
  named like `next`, `url`, `redirect`, `return`, `to`; `OPTIONS`; a CORS check with a foreign `Origin`. Buttons:
  only those not judged risky. User-agent emulation per browser.
- `standard`: adds `TRACE`, and submitting forms with validation payloads.
- `full`: adds POST/PUT/PATCH probes on recorded API endpoints with the same payloads.
- Never: brute force, password guessing, denial of service, exploitation past proof of presence, writing data in
  `safe`. Probes are rate-limited (at most 4 requests per second). The content of an exposed sensitive file is never
  stored or reported, only that it is readable, its status and size, and a hint of what kind of file it is.
- The browser check emulates other browsers' user-agent strings and viewport in Chromium. It finds server-side
  browser sniffing and UA-dependent breakage, not rendering-engine differences; the report says so.

### The report

The HTML report opens with an index table (numbered sections with links and counts), then the executive summary, the
16 checks with their status, findings grouped by category, and appendices (button coverage, pages, endpoints). Every
finding shows: what we found (title, detail, page), what this means (plain language, no jargon), impact, how to fix,
steps to reproduce, references and a screenshot when there is one.

## v1.2: WSTG deep-security tests (the security mode's test registry)

The `security` mode, after its built-in v1.1 VAPT checks, runs a registry of OWASP WSTG tests. Each test is a
`SecTest` in one area file under `extension/src/engine/security/tests/<area>.ts`; they are collected by
`tests/index.ts` and run by `security/run.ts` through a `SecCtx` (`security/context.ts`). Adding a test changes only
its area file. Areas map 1:1 to Finding `Category` values and all roll up under the **vapt** check (check 16) in the
16-check summary (input-validation findings still roll up under check 15).

**Evidence screenshots.** Every security finding carries a screenshot of the exploited/affected page, embedded in the
HTML report. Tests call `ctx.showInTab(url)` to put the proof on screen (in-scope GET only; the scope guard blocks any
off-site hop), then `ctx.finding(...)`, which defaults `evidence: true` — `Session.addFinding` captures the shot even
for info findings. Proof is **inert**: a benign marker element (`<b data-nsp=…>`), a harmless value, or an observed
status/redirect — never attacker JavaScript actually executed, never real data read or changed.

### Safety (unchanged model, applied to every test)

- Scoped to the allowlisted origin(s); rate-limited to 4 requests/second (`Session.pace`); risky URLs refused.
- `SecTest.needs` gates each test: `safe` = passive reads and harmless in-scope GET markers (reflection, headers,
  cookies, storage keys, TLS details, observed redirects, sensitive-path probes); `standard` = adds form/payload
  submission and non-GET read methods like TRACE/OPTIONS; `full` = adds state-changing write-method probes on recorded
  endpoints. Tests whose level is not met are listed in the check note as not run.
- Never: brute force, password guessing, DoS, exploitation beyond proof-of-presence, reading or storing secret values,
  or any write at `safe`. Secret/credential values and file contents are never copied into a finding (key/parameter
  names and sizes only). Authentication/session/authorization tests use only the configured **test accounts**, never
  real users.
- A browser-driven tester cannot do some classic tests safely or at all (raw TLS cipher negotiation, HTTP request
  smuggling, padding-oracle timing). Those are implemented as passive/heuristic detection where CDP exposes the data
  (e.g. cipher from `securityDetails`) and clearly marked in the finding and the check note as detection-only.

### New finding kinds (every kind has a knowledge-base entry; the unit test enforces it)

| Area (`Category`) | Kinds |
|---|---|
| `injection` | `sql-injection`, `nosql-injection`, `command-injection`, `file-inclusion`, `ssrf`, `xxe`, `xml-injection`, `ldap-injection`, `orm-injection`, `ssi-injection`, `xpath-injection`, `http-response-splitting`, `http-smuggling`, `parameter-pollution`, `host-header-injection` |
| `client-side` | `html-injection`, `dom-xss`, `iframe-injection`, `client-url-redirect`, `css-injection`, `client-resource-manipulation`, `websocket-insecure`, `postmessage-insecure`, `web-storage-sensitive` |
| `session` | `session-fixation`, `session-not-rotated`, `session-not-invalidated-logout`, `no-session-timeout`, `exposed-session-id`, `weak-session-id`, `session-puzzling` |
| `authn` | `default-credentials`, `sqli-auth-bypass`, `weak-lockout`, `auth-schema-bypass`, `username-enumeration`, `remember-password-insecure`, `browser-cache-sensitive`, `weak-password-policy`, `weak-security-question`, `insecure-password-reset`, `alt-channel-weak-auth` |
| `authz` | `idor`, `privilege-escalation`, `authz-bypass`, `directory-traversal`, `oauth-misconfig` |
| `logic` | `business-logic-validation`, `request-forgery-logic`, `integrity-check-missing`, `timing-leak`, `rate-limit-missing`, `workflow-bypass`, `app-misuse-defense`, `unexpected-file-type-upload`, `malicious-file-upload`, `race-condition` |
| `crypto` | `weak-cipher`, `padding-oracle`, `cleartext-submission`, `cleartext-channel` |
| `error-handling` | `error-code-disclosure`, `verbose-error` |

`reflected-xss`, `cors-misconfig`, `clickjacking`, `open-redirect`, `sql-error-disclosure`, `trace-enabled`,
`insecure-form-action`, `token-in-storage`, `missing-csrf-token`, `sensitive-data-in-url`, `password-autocomplete`,
`exposed-sensitive-file`, `directory-listing`, `api-no-auth`, and the `input-validation` kinds stay as the v1.1
built-in VAPT checks (not repeated in the registry).
