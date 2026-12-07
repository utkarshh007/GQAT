# Netras service

> The **SpiderNetra Operations Portal** (organizations, users, plans, usage, projects, assessments, audit) is served by
> this service at `/portal` and `/api/v1/*`. See [PORTAL.md](PORTAL.md).

The brain behind the SpiderNetra Chrome extension. It authenticates each client by licence key, meters
usage per month, rate-limits per licence, and answers four calls: `decide` (next action), `judge` (is this
page broken?), `report` (executive summary) and `me` (licence status). The API contract is in
[`../ARCHITECTURE.md`](../ARCHITECTURE.md).

- Node 24 runs the TypeScript directly (built-in type stripping); there is no build step.
- No web framework (`node:http`), SQLite through the built-in `node:sqlite`, `zod` for validation.
- With `ANTHROPIC_API_KEY` set, the brain calls Claude through the Anthropic Messages API. Without it, a
  deterministic rule-based brain answers every call, so everything works offline.

## Run

```sh
cd server
npm install
npm run issue-licence -- "Acme QA" trial   # prints a key once
npm start                                  # http://127.0.0.1:8787
npm run dev                                # restarts on file changes
npm test                                   # node:test suite, offline
npm run typecheck
```

```sh
curl http://127.0.0.1:8787/health
curl -H "Authorization: Bearer ns_live_..." http://127.0.0.1:8787/v1/me
```

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8787` | Port to listen on. |
| `HOST` | `127.0.0.1` | Interface to bind. Use `0.0.0.0` in a container behind a proxy. |
| `ANTHROPIC_API_KEY` | unset | Turns on the Claude brain. Unset: the rule-based brain. Never logged. |
| `NETRAS_MODEL` | `claude-opus-5-5` | Model for `judge` and `report` (and `decide` unless overridden). |
| `NETRAS_DECIDE_MODEL` | `NETRAS_MODEL` | Model for `decide`, which is called on every step. Set a cheaper model here, e.g. `claude-sonnet-5-5`. |
| `DATABASE_PATH` | `data/netras.db` | SQLite file for licences and usage. The directory is created if needed. |
| `ALLOWED_EXTENSION_IDS` | unset | Comma-separated Chrome extension ids allowed by CORS. Unset: any `chrome-extension://` origin. Set this in production to your published extension id (and your unpacked dev id if needed). |
| `BODY_LIMIT_BYTES` | `2097152` | Maximum request body (2 MB, enough for a 1280px JPEG screenshot). |
| `NETRAS_MODEL_TIMEOUT_MS` | `25000` | Timeout for each model call. Each call is retried once on timeout, network error, 408/409/429 or 5xx. |
| `PORTAL_ORIGIN` | unset | Public origin of the operations portal (for the CSRF origin check). https also enables Secure cookies. |
| `COOKIE_SECURE` | unset | `1` forces the Secure flag on portal session cookies. |
| `PAYMENT_PROVIDER` | unset | `razorpay` (with `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET`) or `dev` (local testing; refused when `NODE_ENV=production`). Unset: plan purchases are off. See PORTAL.md. |
| `ALLOW_PRIVATE_TARGETS` | unset | `1` lets self-serve users scan localhost/private addresses (development; ignored in production). |
| `ANTHROPIC_BASE_URL` | `https://api.anthropic.com` | Override for a proxy/gateway. |
| `SMTP_HOST` | `smtp.gmail.com` | Mail server for outgoing account email. |
| `SMTP_PORT` | from `SMTP_SECURITY` | `465` for TLS, `587` for STARTTLS, `25` for none. |
| `SMTP_SECURITY` | from `SMTP_PORT` | `tls` (implicit TLS), `starttls`, or `none` (only to a relay on this machine or a private address). |
| `SMTP_USER` | unset | SMTP username. With `SMTP_USER` and `SMTP_PASS` unset, email is off unless it is configured in the portal. |
| `SMTP_PASS` | unset | SMTP password (a Gmail app password; its spaces are ignored). Never logged. |
| `SMTP_AUTH` | `auto` | `auto` (PLAIN or LOGIN, whichever the server offers), `login`, `plain`, or `none` for a relay that authorises by address. |
| `MAIL_FROM` | `SMTP_USER` | The From address and the envelope sender. |
| `MAIL_FROM_NAME` | `SpiderNetra` | The display name in the From header. |
| `MAIL_REPLY_TO` | unset | Default Reply-To. |
| `SMTP_TLS_REJECT_UNAUTHORIZED` | `1` | `0` accepts a self-signed certificate (an internal relay only). |
| `SMTP_TIMEOUT_MS` | `20000` | Timeout for each SMTP conversation. |
| `NOTIFY_EMAIL` | `MAIL_FROM` | Where sign-up and sign-in notices for the operator go. |
| `SETTINGS_KEY` | unset | 32 random bytes as hex, used to encrypt the SMTP password saved in the portal. Unset: a key is generated and kept in the database, which protects the password from a stray log line but not from anyone holding the database file. |

### Outgoing email

Account email (the welcome message, sign-in alerts, operator notices and password-reset links) is off until an SMTP
server is configured. There are two places to do it, and they work together:

- **The environment**, with the `SMTP_*` variables above. This is the starting point and the fallback.
- **The operations portal**, under *Settings -> Email*, which a super admin or operations admin can edit while the
  server runs: host, port, encryption, authentication mechanism, credentials, sender, Reply-To, certificate
  verification, timeout, the operator address and which of the emails go out. It also tests the connection, sends a
  test message and shows every delivery attempt with the mail server's own error text.

Settings saved in the portal win over the environment, and apply to the next message without a restart. "Revert to
environment" on that page deletes them, including the stored password. The password is encrypted at rest (see
`SETTINGS_KEY`) and is never returned by the API: the portal only shows whether one is set.

## Licences

```sh
npm run issue-licence -- "<client name>" [trial|team|enterprise]
npm run revoke-licence                      # list licences with this month's usage
npm run revoke-licence -- lic_0123456789abcdef   # revoke by id (or pass the key itself)
```

- Keys look like `ns_live_` + 32 random base62 characters. The key is printed once; only its SHA-256 hash is
  stored, plus its first 12 characters (`ns_live_AbCd`) so support can identify it.
- A revoked, unknown or missing key gets `401`.
- The scripts use the same `DATABASE_PATH` as the server; run them on the server host (or against the same
  volume). SQLite runs in WAL mode, so issuing a licence while the server runs is fine.

| Plan | Runs / month | Actions / month |
|---|---|---|
| trial | 20 | 5,000 |
| team | 500 | 200,000 |
| enterprise | 5,000 | 2,000,000 |

Metering (UTC calendar months):

- A **run** is counted the first time a `runId` is seen in a month (only a hash of the runId is stored). A new
  run over the limit gets `402`; runs already started may continue.
- An **action** is one `decide` or one `judge` call. Over the limit: `402`. `report` calls are counted but not
  limited beyond the run limit.
- Invalid requests (400) are not metered. `GET /v1/me` shows this month's usage and the plan limits.

Rate limits per licence (token bucket, in memory, per process). No route hands out more than five requests at a
time, and none refills faster than five a second: `decide` 5/s with bursts of 5, `judge` 2/s (burst 5), `report`
1/s (burst 3), `me` 5/s (burst 5). Over the limit: `429` with `Retry-After`.

## API notes

Endpoints, request and response shapes are as in `ARCHITECTURE.md`. Details the service adds:

- `GET /health` (no auth): `{ ok, version, brain: "claude" | "rules" }`.
- Errors are always `{ "error": string }`: 400 bad input (the message names the field, e.g.
  `invalid request: page.controls[3].risky: Invalid input: expected boolean, received undefined`), 401, 402,
  403 (origin not allowed), 404, 405, 413 (body too large), 415 (not `application/json`), 429, 500.
- Validation is strict: unknown fields are rejected, and the documented limits are enforced (page text ≤ 4000
  chars, ≤ 120 controls, ≤ 20 history entries, ≤ 200 findings).
- `decide` also accepts optional `safety` (`"safe"` default) and `scope` (origins; default: the page's
  origin). The service refuses model actions that break the safety rules: risky controls below `full`,
  form submits at `safe`, typing into password fields, navigating out of scope, unknown control ids.
- `history` entries may be strings or `{ action?, url?, outcome?, result?, at? }` objects.
- `judge.screenshot` may be raw base64 or a `data:image/jpeg;base64,` URL; it must be a JPEG at most 1280px wide.
- `/v1/me` also returns `month` (`"YYYY-MM"`).

## Privacy

- Page content is never stored or logged. The database holds licences (hashed keys), monthly counters and
  hashed run ids with timestamps.
- Before anything is sent to the model, password/secret/token values, card numbers (Luhn-checked), JWTs,
  bearer tokens, well-known API key formats and long opaque tokens are replaced with `[redacted]` markers;
  sensitive URL query parameters and URL credentials are removed; text typed in earlier steps is replaced by
  its length; finding screenshots are never sent with `report`.
- Logs are one JSON line per request: method, path, status, duration, licence id. Model calls log only model,
  status and duration.

## Model behaviour

- `decide`: an expert-QA-tester prompt with the mode, safety level, scope, budget, the last 20 actions and the
  page digest; the model returns `{ action, reason }` (JSON schema output), which is validated against the
  `Action` type and the safety rules. Anything invalid falls back to the rule brain (the reason then ends with
  "(rule-based fallback)"). Effort `low`.
- `judge`: the screenshot as an image block plus the digest; returns validated `{ severity, title, detail }`
  issues with an instruction to avoid false positives. Effort `medium`.
- `report`: a plain-text executive summary (≤ 200 words) for a QA lead. Effort `low`.
- Page content is marked as untrusted data in the prompts (prompt-injection defence).
- For models that support it, requests opt in to the server-side refusal fallback (`fallbacks: "default"`).
  A refusal, an API error after one retry, or a timeout falls back to the rule brain, so the extension always
  gets an answer.

## Deploying behind HTTPS

Run the service on a private port and put a TLS-terminating reverse proxy in front of it. The extension must
call it over `https://`.

Caddy (automatic certificates):

```
netras.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

nginx:

```nginx
server {
    listen 443 ssl http2;
    server_name netras.example.com;
    ssl_certificate     /etc/letsencrypt/live/netras.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/netras.example.com/privkey.pem;
    client_max_body_size 3m;
    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_read_timeout 90s;
    }
}
```

Checklist:

- Set `ALLOWED_EXTENSION_IDS` to the published extension id.
- Keep `ANTHROPIC_API_KEY` in the host's secret store, not in the repository.
- Put `DATABASE_PATH` on a persistent volume and back it up. Run one instance per database file: rate limits
  are in memory per process, and SQLite is a single-host store.
- Allow at least 60 s for proxy read timeouts (a model call can take 25 s, retried once).
- Run as a service (systemd, a container with `node src/index.ts`, etc.); it shuts down cleanly on SIGTERM.
