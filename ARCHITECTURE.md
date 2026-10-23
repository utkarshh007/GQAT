# Netras Spider — architecture (v1)

An AI QA tester for any web application, shipped as a **Chrome extension** with a toolbar toggle (like Gemini's).
A QA engineer opens their app, clicks the spider, picks what to test, and watches it work in a side panel. The
"brain" runs on the **Netras service** (hosted by Netras), which holds the AI key, authenticates each client by
licence key and meters usage.

```
netras-spider/
  extension/          Chrome extension, Manifest V3, plain TypeScript built with esbuild (no framework)
    manifest.json
    src/background.ts   service worker: toggle, runs, chrome.debugger (CDP) control of the tested tab
    src/engine/         the tester: explore, functional, ui, monkey, api (component + API checks)
    src/panel/          side panel UI (start/stop, live findings, settings, reports)
    src/shared/         types and messages shared by the parts above (the contract in this file)
  server/             Netras service: Node + TypeScript, HTTP API, SQLite for licences and usage
    src/index.ts        HTTP server (node:http, no framework)
    src/brain.ts        calls Claude (Anthropic Messages API); a rule-based fallback when no key is set
    src/licences.ts     licence keys (hashed), usage metering, rate limits
    scripts/issue-licence.ts
  docs/               user guide, privacy and safety notes
```

## How a run works

1. The tester opens their app and clicks the spider icon. The side panel opens.
2. They set the **scope**: the origin(s) the spider may visit (pre-filled with the current tab's origin; it never
   leaves them), the **test modes** to run, a time budget, optional **test accounts** (role name, username, password,
   login URL), and the **safety level**.
3. Start: the background worker attaches `chrome.debugger` to that tab (Chrome shows its standard "is debugging this
   browser" banner) and runs the engine. Every action is a real CDP input event; the engine reads the page through
   CDP (`Runtime`, `DOM`, `Page`, `Network`, `Log`).
4. Findings stream to the side panel. Stop (or the time budget) ends the run; the report is kept in
   `chrome.storage.local` and can be downloaded as HTML and JSON.

## Test modes

| Mode | What it does |
|---|---|
| `explore` (QA) | Visits every reachable page in scope, presses every safe control, opens tabs, menus and dialogs; records crashes, console errors, failed requests (4xx/5xx), error screens, dead links, controls that do nothing, slow pages. |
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
- Passwords are only typed into the login form of a configured test account; they are never sent to the Netras
  service. Page text sent to the brain is truncated and has values of password/credit-card-like fields removed.

## The Netras service API (the brain)

All requests: `POST`, JSON, header `Authorization: Bearer <licence key>`. Responses JSON. Errors:
`{ "error": string }` with 401 (bad licence), 402 (plan limit), 429 (rate limit), 400 (bad input).

- `POST /v1/decide` — choose the next action.
  Request: `{ runId, mode, goal, page: PageDigest, history: ActionSummary[] (last 20), budget: { secondsLeft }, safety: SafetyLevel, scope: string[] }`
  Response: `{ action: Action, reason: string }`. The service re-checks the action against `safety` and `scope` and
  substitutes a rule-based action if it breaks them.
- `POST /v1/judge` — does this page look broken? Request: `{ runId, page: PageDigest, screenshot?: base64 JPEG (max
  1280px wide), expectation?: string }` Response: `{ issues: { severity, title, detail }[] }`
- `POST /v1/report` — write the executive summary. Request: `{ runId, findings: Finding[] (max 200, **without**
  `screenshot`), stats: Record<string, number | string | boolean> (max 100 entries) }` Response: `{ summary: string }`
- `GET /v1/me` — licence status: `{ client, plan, month, usage: { runsThisMonth, actionsThisMonth }, limits }`
- `GET /health` — `{ ok, version, brain: "claude" | "rules" }` (no licence needed).

Unknown fields are rejected with 400 naming the field, so the extension sends exactly these shapes. Other statuses:
403 (origin not an allowed extension), 413 (body over 2 MB), 415 (not JSON). A screenshot may be raw base64 or a
`data:image/jpeg;base64,` URL, at most 1280 px wide.

Without an Anthropic key configured, the service uses a deterministic rule-based brain, so it is testable offline.

## Shared types (extension/src/shared/types.ts is the source of truth)

```ts
type Mode = "explore" | "functional" | "ui" | "monkey" | "api";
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
