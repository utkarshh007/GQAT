# WSTG error-handling-area demo defects (v1.2)

All routes live in `demo-app/wstg/errors.mjs`, discovered through the lab manifest at `/wstg/errors.json`. Stack
traces and paths are clearly fake.

## Planted defects (must be reported)

| e2e id | Route | Kind | How it is proved (safe) |
|---|---|---|---|
| 90 | `/wstg/errors/debug?x=` | `error-code-disclosure` | Returns a Werkzeug/Flask debug page (framework banner + traceback) instead of a friendly error. |
| 91 | `/wstg/errors/trace?n=` | `verbose-error` | Leaks a stack trace with a server file path (`/var/www/acme/handlers/report.js:88:21`) and a version (`Node.js v18.16.0`). |

`verbose-error` deliberately does **not** duplicate the existing `stack-trace` / `api-stack-trace` kinds from other
modes, nor a framework debug page already reported as `error-code-disclosure`: the test skips a URL that already has
those findings (`ctx.s.hasFindingOf`).

## Traps (safe look-alikes — must NOT be reported)

| id | Route | Looks like | Why it is safe |
|---|---|---|---|
| 92 | `/wstg/errors/clean?x=` | verbose/error-code disclosure | Returns a friendly, generic error ("Something went wrong. Reference 4821.") with no stack trace, path or version. Not in the manifest, so the scanner never flags it. |
