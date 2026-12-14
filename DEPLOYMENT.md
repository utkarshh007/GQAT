# Deploying SpiderNetra

A complete path from an empty server to users running scans: the service on your own host behind HTTPS, the
extension in the browser stores, and the Bridge on each Firefox user's machine.

Read [README.md](README.md) first if you have not run SpiderNetra locally — this guide assumes you know what the
three pieces are. For what the service does internally see [server/README.md](server/README.md); for the portal's
roles, plans and metering see [server/PORTAL.md](server/PORTAL.md).

---

## What you are deploying

| Piece | Where it runs | Who installs it | Deployed how |
|---|---|---|---|
| **Netras service** | One Linux host you own | You, once | Docker Compose, behind Caddy (§1) |
| **Browser extension** | Each user's browser | Each user, from a store | Built with your service address baked in, uploaded to each store (§4) |
| **SpiderNetra Bridge** | Each Firefox user's machine | Each Firefox user, by hand | A script in `bridge/` (§5) |

```
  Chrome / Edge / Brave / Opera ──┐
                                   ├──▶  https://api.yourdomain.com  ──▶  Claude API
  Firefox ──▶ Bridge (local) ─────┘       (service + /portal)              (optional)
```

Everything server-side is **one container and one SQLite file**. There is no database server, no queue and no
cache to run.

---

## Decide these five things first

| | What you need | If you skip it |
|---|---|---|
| **Domain** | A hostname you control, e.g. `api.yourdomain.com`, pointing at the host | The extension cannot be released at all — `npm run release` refuses anything but a public `https://` origin |
| **Host** | A small always-on Linux box with ports 80 and 443 open | — |
| **AI brain** | An `ANTHROPIC_API_KEY` | Everything still works, answered by the deterministic rule-based brain, with less insightful findings |
| **Email** | An SMTP account (e.g. Gmail with an app password) | No welcome mail, no sign-in alerts, no password-reset links; invitations must be copied by hand |
| **Payments** | Razorpay live keys and a webhook secret | Self-serve plan purchases are switched off and the portal says so; you record subscriptions by hand |

Only the first two are required.

---

## 1. The service

### 1.1 What the host needs

- Linux (x86-64 or arm64), Docker Engine with the Compose plugin.
- 1 vCPU, 1 GB RAM and 10 GB disk is enough to start. The service is I/O-light; model calls are outbound HTTPS.
- **Ports 80 and 443 reachable from the internet.** Caddy fetches the TLS certificate over the ACME HTTP
  challenge on port 80, so you cannot firewall it off before the first start.
- Node 24+ only if you intend to run the scripts outside the container.

> **Run exactly one instance.** Rate limits live in memory per process and SQLite is a single-host store. Two
> containers, or two hosts behind a load balancer, will double every limit and corrupt nothing but will serve
> inconsistent quota decisions. There is no horizontal scaling story — scale the box, not the count.

### 1.2 DNS first

Point an `A` (and `AAAA`, if you have IPv6) record at the host and let it propagate **before** starting Caddy. A
certificate request against a hostname that does not resolve yet fails and backs off.

```sh
dig +short api.yourdomain.com     # must print your host's IP
```

### 1.3 Get the code

```sh
git clone <your-remote> spidernetra
cd spidernetra
```

### 1.4 The environment file

```sh
cp deploy/.env.production.example deploy/.env.production
chmod 600 deploy/.env.production
```

> **The example file is incomplete.** `deploy/.env.production.example` carries no `SMTP_*` variables and no
> `SETTINGS_KEY`. Copy the ones you need from the tables in §1.6. `deploy/.env.production` is gitignored — keep it
> that way, and keep a copy in your secret store, not only on the host.

### 1.5 Generate `SETTINGS_KEY`

This key encrypts the SMTP password that an administrator saves in the portal.

```sh
openssl rand -hex 32
```

Put the output in `SETTINGS_KEY`. If you leave it unset the service generates a key and keeps it **in the database**
— which protects the password from a stray log line but not from anyone who has the database file. Set it.

### 1.6 Variable reference

Everything the service reads. Defaults are in [server/README.md](server/README.md); this table is what matters in a
deployment.

**Identity, TLS and the portal**

| Variable | Set it to | Why |
|---|---|---|
| `DOMAIN` | `api.yourdomain.com` | Caddy's site address. Used by Compose for `${DOMAIN}` substitution |
| `ACME_EMAIL` | `ops@yourdomain.com` | Let's Encrypt expiry notices |
| `PORTAL_ORIGIN` | `https://api.yourdomain.com` | The CSRF origin check compares against this. https also turns on `Secure` session cookies, and makes password-reset links absolute |
| `COOKIE_SECURE` | `1` | Belt and braces alongside the above |
| `NODE_ENV` | `production` | Refuses the `dev` payment provider, ignores `ALLOW_PRIVATE_TARGETS`, and is required for live Razorpay keys |
| `HOST` | `0.0.0.0` | Already set by the Dockerfile and the compose file — the container must bind all interfaces for Caddy to reach it |

**Database**

| Variable | Set it to | Why |
|---|---|---|
| `DATABASE_PATH` | `/data/netras.db` | Already set by the compose file. `/data` is the `spider-data` volume — the only state you must back up |

**The AI brain** (optional)

| Variable | Set it to | Why |
|---|---|---|
| `ANTHROPIC_API_KEY` | your key | Unset: the rule-based brain answers everything. Never logged |
| `NETRAS_MODEL` | `claude-opus-5-5` | Used for `judge` and `report` |
| `NETRAS_DECIDE_MODEL` | `claude-sonnet-5-5` | `decide` runs on every single step — a cheaper model here is the single biggest cost lever |
| `NETRAS_MODEL_TIMEOUT_MS` | `25000` | Each call is retried once. Keep the proxy's read timeout above twice this |

**Outgoing email** — see §2 for the whole story

| Variable | Set it to |
|---|---|
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_SECURITY` | e.g. `smtp.gmail.com` / `465` / `tls` |
| `SMTP_USER` / `SMTP_PASS` | the mailbox and an **app password**, not the account password |
| `SMTP_AUTH` | `auto` unless your relay needs `login`, `plain` or `none` |
| `MAIL_FROM` / `MAIL_FROM_NAME` / `MAIL_REPLY_TO` | the sender users see |
| `NOTIFY_EMAIL` | where sign-up and sign-in notices for you go |
| `SETTINGS_KEY` | §1.5 |

**Payments** — see §3

| Variable | Set it to |
|---|---|
| `PAYMENT_PROVIDER` | `razorpay`, or leave unset to switch purchases off |
| `RAZORPAY_KEY_ID` / `RAZORPAY_KEY_SECRET` / `RAZORPAY_WEBHOOK_SECRET` | from the Razorpay dashboard |

**Clients and safety**

| Variable | Set it to | Why |
|---|---|---|
| `ALLOWED_EXTENSION_IDS` | **leave unset until §4.2** | Comma-separated extension ids allowed by CORS. Read §4.3 before you set this — it blocks Firefox |
| `ALLOW_PRIVATE_TARGETS` | leave unset | Would let users scan localhost and private ranges. Ignored when `NODE_ENV=production`, but do not rely on that |
| `BODY_LIMIT_BYTES` | `2097152` (default) | 2 MB, enough for a 1280px JPEG screenshot. Raising it means raising Caddy's `max_size` too |

### 1.7 Start it

```sh
docker compose -f deploy/docker-compose.prod.yml --env-file deploy/.env.production up -d --build
```

**Both env mechanisms are needed and they do different jobs:**

- `--env-file deploy/.env.production` gives *Compose itself* the variables, so `${DOMAIN}` and `${ACME_EMAIL}` in
  the compose file resolve. Leave it out and Caddy starts with an empty site address and serves nothing.
- `env_file: .env.production` inside the compose file (relative to `deploy/`) passes the whole file into the
  **service container**.

### 1.8 Check it

```sh
curl -s https://api.yourdomain.com/health
# {"ok":true,"version":"0.1.0","brain":"claude"}

curl -s -o /dev/null -w '%{http_code}\n' https://api.yourdomain.com/      # 302 -> /portal/
docker compose -f deploy/docker-compose.prod.yml logs -f spider
```

`brain` tells you whether your API key was picked up: `claude` or `rules`. The first log line confirms the rest:

```json
{"event":"listening","url":"http://0.0.0.0:8787","brain":"claude","payments":"razorpay",
 "email":"on (smtp.gmail.com:465 tls, from ..., settings from the environment)",
 "privateTargets":false,"corsExtensionIds":"any"}
```

Read every field of that line before going further — it is the fastest way to catch a variable that did not land.

### 1.9 The first administrator

There is **no public admin sign-up**. The first super admin is created on the host:

```sh
docker compose -f deploy/docker-compose.prod.yml exec spider \
  npm run create-admin -- you@yourdomain.com "Your Name" super_admin
```

It prints a generated password **once**. Sign in at `https://api.yourdomain.com/portal`, change it, and create the
rest of your team from inside the portal. Roles: `super_admin`, `operations_admin`, `billing_admin`,
`security_auditor` — the permission matrix is in [server/PORTAL.md](server/PORTAL.md).

### 1.10 Licence keys

The shipped extension authenticates with a licence key against the `/v1` API (see §8 for why it is not the portal's
newer assessment contract yet).

```sh
docker compose -f deploy/docker-compose.prod.yml exec spider \
  npm run issue-licence -- "Acme QA" team
```

The key (`ns_live_…`) is printed once; only its SHA-256 hash and first 12 characters are stored.

| Plan | Runs / month | Actions / month |
|---|---|---|
| trial | 20 | 5,000 |
| team | 500 | 200,000 |
| enterprise | 5,000 | 2,000,000 |

To list usage or revoke: `npm run revoke-licence` with no argument lists, with a licence id or key revokes. Issuing
while the service runs is safe — SQLite is in WAL mode.

---

## 2. Outgoing email

Account email is off until SMTP is configured. There are two places to do it and they work together:

- **The environment** (`SMTP_*`), the starting point and the fallback.
- **The portal**, under *Settings → Email*, which a super admin or operations admin edits **while the server runs**.

Settings saved in the portal win over the environment and apply to the next message with no restart. *Revert to
environment* on that page deletes them, including the stored password. The password is encrypted at rest with
`SETTINGS_KEY` and is never returned by the API or written to the audit trail — the portal only shows whether one
is set.

**Gmail:** turn on 2-Step Verification, create an app password at <https://myaccount.google.com/apppasswords>, and
use that as `SMTP_PASS`. Its spaces are ignored. Port 465 with `SMTP_SECURITY=tls`.

That page also gives you three things worth using on the day you deploy:

1. **Test connection** — opens the SMTP conversation and reports the server's own error text, without sending.
2. **Send a test message** — a real delivery, using the values in the form even if you have not saved them.
3. **The delivery log** — every attempt, with the mail server's error. Check it after the first sign-up.

`SMTP_SECURITY=none` is refused unless the host is local or private, so you cannot accidentally send credentials
in the clear to the internet.

---

## 3. Payments

Set `PAYMENT_PROVIDER=razorpay` with `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET` and `RAZORPAY_WEBHOOK_SECRET`.

Two guards you should know about, because they fail loudly at start-up:

- Live keys (`rzp_live_…`) are **refused unless `NODE_ENV=production`**.
- `PAYMENT_PROVIDER=dev` (the local test provider) is **refused when `NODE_ENV=production`**.

Configure the webhook in the Razorpay dashboard:

```
URL:    https://api.yourdomain.com/api/v1/billing/webhooks/razorpay
Events: payment.captured, order.paid, payment.failed, refund.processed
Secret: the same value as RAZORPAY_WEBHOOK_SECRET
```

Signatures are verified over the raw body and each event id is processed once. Whichever arrives first — the
browser returning from checkout, or the webhook — activates the subscription; the other is a no-op.

---

## 4. The extension in the stores

### 4.1 Build with your service address baked in

```sh
cd extension
npm install
SERVICE_URL=https://api.yourdomain.com npm run release        # Chromium stores
SERVICE_URL=https://api.yourdomain.com npm run zip:firefox    # Firefox
```

`SERVICE_URL` is compiled into the bundle as the default service address. Without it the extension looks for the
service on the user's own machine at `http://127.0.0.1:8787`, which is why a locally built zip is not shippable.

`npm run release` refuses to produce a zip that would be broken in the wild. It rejects a non-`https` scheme,
`localhost`, `127.*`, `10.*`, `192.168.*`, `example`/`test`/`invalid` hostnames, and any URL with a path, query or
fragment; then it greps the built `dist/panel.js` to prove the address actually landed and that no placeholder is
left. It prints the zip path and its SHA-256.

The same Chromium zip goes to the **Chrome Web Store**, **Microsoft Edge Add-ons** and **Opera Add-ons**. Bump
`"version"` in `extension/manifest.json` (and `manifest.firefox.json` for Firefox) before each upload — a store
rejects a re-upload of the same version.

### 4.2 Then lock down CORS

There is an unavoidable ordering problem: `ALLOWED_EXTENSION_IDS` wants the published extension id, and you do not
learn that id until the store has accepted your first upload.

1. First upload with `ALLOWED_EXTENSION_IDS` **unset** — any `chrome-extension://` origin is accepted.
2. Take the id from the store listing (and from the other stores — Edge and Opera assign their own).
3. Put them in `ALLOWED_EXTENSION_IDS` as a comma-separated list and restart the service.
4. Confirm `corsExtensionIds` is no longer `any` in the start-up log line.

Add your unpacked development id too, if you test against production.

### 4.3 Warning: `ALLOWED_EXTENSION_IDS` blocks Firefox

Firefox gives each **installation** its own random `moz-extension://<uuid>` origin. There is no stable id to
allowlist. The check accepts a request when the id list is empty *or* contains the caller's id — so the moment you
set `ALLOWED_EXTENSION_IDS` to your Chrome and Edge ids, **every Firefox user is refused with `403 origin not
allowed`**.

If you publish on Firefox, you must either leave `ALLOWED_EXTENSION_IDS` unset — accepting any extension origin,
and relying on the licence key as the real authentication — or accept that Firefox will not work. There is no
middle setting today.

---

## 5. Firefox users and the Bridge

Firefox does not let an extension use a debugger, so scans run through a companion program that drives a dedicated
Firefox window over WebDriver BiDi. **Each user installs it on their own machine**, after installing the add-on:

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File install.ps1
```

```sh
# macOS / Linux
sh install.sh
```

The installer copies the Bridge to `%LOCALAPPDATA%\SpiderNetra\bridge` or `~/.spidernetra/bridge` and registers it
with Firefox as a native-messaging host for the add-on `spidernetra@netras.io` **only**. Firefox must be restarted
afterwards. Uninstall with `install.ps1 -Uninstall` or `install.sh --uninstall`.

This is a real adoption cost: it needs Node 24 on the user's machine, a terminal, and on Windows an execution-policy
bypass. Budget for support questions, and ship the Chromium build to anyone who has a choice. Details in
[bridge/README.md](bridge/README.md).

---

## 6. Before you call it live

- [ ] `https://api.yourdomain.com/health` answers over a valid certificate, and `brain` is what you expect.
- [ ] `NODE_ENV=production` is set — verify `privateTargets:false` in the start-up line.
- [ ] `PORTAL_ORIGIN` is the exact public https origin, and portal writes succeed (a mismatch gives 403 on every
      write, not at start-up).
- [ ] `SETTINGS_KEY` is set and stored somewhere other than the host.
- [ ] `deploy/.env.production` is `chmod 600`, untracked, and backed up to a secret store.
- [ ] `ANTHROPIC_API_KEY` came from the host's environment, never from a file in the repository.
- [ ] The first super admin exists, its one-time password has been changed, and a second admin exists so one lost
      password is not a lockout.
- [ ] A test email arrived, and the portal's mail log shows it.
- [ ] A payment webhook has been delivered at least once (use the dashboard's test delivery).
- [ ] An automated backup of `/data/netras.db` runs, and **you have restored one**.
- [ ] You have read §8 — especially the reverse-proxy rate-limit issue, which will bite a self-serve launch.

---

## 7. Running it

### Backups

One SQLite file in WAL mode. Never copy it with `cp` while the service runs — you would capture a torn database
without its write-ahead log. Take a consistent online backup instead. The Alpine image has no `sqlite3` CLI, but
Node's built-in SQLite does the job, and `VACUUM INTO` writes one consistent file with the WAL folded in without
blocking writers:

```sh
docker compose -f deploy/docker-compose.prod.yml exec spider node -e '
  const { DatabaseSync } = require("node:sqlite");
  const out = `/data/backup-${new Date().toISOString().slice(0, 10)}.db`;
  const db = new DatabaseSync("/data/netras.db", { readOnly: true });
  db.exec(`VACUUM INTO '${out}'`);
  db.close();
  console.log(out);
'
```

Then copy it off the volume and off the host, encrypted:

```sh
docker compose -f deploy/docker-compose.prod.yml cp spider:/data/backup-2026-12-08.db ./
```

Verify a backup rather than trusting it — `PRAGMA integrity_check` on the copy must return `ok`:

```sh
node -e 'const { DatabaseSync } = require("node:sqlite");
         const db = new DatabaseSync(process.argv[1], { readOnly: true });
         console.log(db.prepare("PRAGMA integrity_check").get());' ./backup-2026-12-08.db
```

**Restore:** stop the service, replace `netras.db`, delete any `-wal` and `-shm` files beside it, start the service.
Migrations already applied are skipped. Test this on a scratch host regularly — an untested backup is not a backup.

### Upgrades

```sh
git pull
docker compose -f deploy/docker-compose.prod.yml --env-file deploy/.env.production up -d --build
```

Migrations are ordered and recorded in `schema_migrations`; applied ones are skipped. It is a single container, so
expect a few seconds of downtime. The service shuts down cleanly on SIGTERM. Take a backup first.

### Logs

One JSON line per request: method, path, status, duration, licence id. Model calls log only model, status and
duration. **Page content is never logged**, and neither are API keys or SMTP passwords.

```sh
docker compose -f deploy/docker-compose.prod.yml logs -f --tail=100 spider
```

### What to watch

| Signal | Where | Why |
|---|---|---|
| `GET /health` | HTTP check every 30 s | The container has its own `HEALTHCHECK` too |
| Disk on the volume | host | Screenshots are not stored, but the audit trail and usage rows only grow |
| The mail log | portal → Settings → Email | Silent email failure is otherwise invisible |
| The audit trail | portal → Audit | Append-only; denied sign-ins and refused scans land here |
| `429` and `402` rates | logs | 429 means a limit is biting (see §8); 402 means a licence is out of quota |

---

## 8. Known limits and gaps

Read this section before launch — these are properties of the current code, not speculation.

### Per-address rate limits collapse behind the reverse proxy

The service reads the client address from the socket (`req.socket.remoteAddress`) and does **not** honour
`X-Forwarded-For`. Behind Caddy every request appears to come from one address: the proxy's. Six endpoints are
limited per address, each allowing **5 requests per window**:

| Endpoint | Window | Effect behind the proxy |
|---|---|---|
| sign-up (`register`) | 1 hour | **5 sign-ups per hour for all users combined** |
| password-reset request | 1 hour | 5 per hour, everyone |
| email verification | 1 hour | 5 per hour, everyone |
| reset completion | 1 hour | 5 per hour, everyone |

For a self-serve launch this is a hard failure: the sixth person to sign up in an hour is refused with *"too many
sign-ups from this address"*. Two ways out — trust `X-Forwarded-For` from the proxy (Caddy sets it) and key the
limits on the real client address, or raise `MAX_REQUESTS` for these specific routes. Until one of them is done,
keep sign-up invitation-only.

The same applies to the sign-in throttle, which is keyed on `email|address`: behind a proxy the address is
constant, so it degrades to per-email only. [server/PORTAL.md](server/PORTAL.md) claims "one attacker cannot lock
another person out of their account" — that claim does not hold behind a reverse proxy. Three wrong passwords for a
known email lock that account for 15 minutes from anywhere.

Limits on the `/v1` API (`decide`, `judge`, `report`, `me`) are keyed per **licence**, not per address, and are
unaffected.

### One instance only

Rate limits and abuse counters are in-memory per process; SQLite is single-host. You cannot run two replicas.

### The extension does not use the portal's assessment contract yet

The shipped extension authenticates with a licence key against `/v1`. The portal's newer flow — installation
tokens, `policy`, `assessments`, `events`, `finish` — is implemented and tested on the server but the extension
does not call it. So today, portal projects and quotas do not govern what the released extension does; licences do.
Plan around that, and see "Remaining work" in [server/PORTAL.md](server/PORTAL.md).

### Findings are not stored server-side

The portal keeps severity counts, not findings or evidence. Reports live in the user's browser and are exported as
HTML or JSON from the panel. There is no server-side report archive to point an auditor at.

### Documentation drift to be aware of

- `deploy/.env.production.example` has no `SMTP_*` and no `SETTINGS_KEY` (§1.4).
- `server/PORTAL.md` still says invitations have no email service; SMTP now exists, though invitations themselves
  are still copied by hand.
- Test counts quoted in `server/PORTAL.md` predate the current suites; `npm test` is authoritative.

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `403 origin not allowed` from the extension | `ALLOWED_EXTENSION_IDS` does not contain this install's id — on Firefox it never can | §4.3. Confirm with `corsExtensionIds` in the start-up log |
| `429 too many sign-ups from this address` with few users | Per-address limits behind the proxy | §8 |
| Caddy never gets a certificate | DNS not resolving yet, or port 80 blocked | `dig +short api.yourdomain.com`; open 80; read `docker compose logs caddy` |
| Caddy serves nothing, logs an empty site address | `--env-file` was omitted, so `${DOMAIN}` was empty | §1.7 |
| Portal sign-in works, every save returns 403 | `PORTAL_ORIGIN` does not match the address in the browser's bar | Set it to the exact origin, restart |
| Signed out on every page load | Cookie not `Secure`-able over plain http, or origin mismatch | Serve over https; set `COOKIE_SECURE=1` and `PORTAL_ORIGIN` |
| `brain:"rules"` when you expected Claude | `ANTHROPIC_API_KEY` did not reach the container | Check it is in `deploy/.env.production`, not only your shell; re-`up -d` |
| Email silently never arrives | Not configured, or the relay rejected it | Portal → Settings → Email → Test connection, then read the delivery log |
| `PAYMENT_PROVIDER=dev is refused` at start-up | `NODE_ENV=production` with the test provider | Use Razorpay keys, or drop `NODE_ENV` on a staging box |
| `live Razorpay keys need NODE_ENV=production` | `rzp_live_…` without production | Set `NODE_ENV=production`, or use `rzp_test_…` keys |
| `402` from the API | The licence is out of monthly runs or actions | `npm run revoke-licence` lists usage; issue a larger plan |
| "Another scan is still running" | A previous run was lost without finishing | It clears itself on the next worker start, or cancel the assessment in the portal |
| `413 request body too large` | A screenshot above `BODY_LIMIT_BYTES` | Raise it **and** Caddy's `request_body max_size` together |
| Model calls time out behind the proxy | Proxy read timeout below ~60 s | The shipped Caddyfile uses 90 s; keep it above twice `NETRAS_MODEL_TIMEOUT_MS` |
