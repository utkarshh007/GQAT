# GQAT Operations Portal

The control plane for GQAT: organizations, users and roles, plans and subscriptions, usage and quotas,
projects and authorized origins, extension installations, assessments and an append-only audit log. It is part of
the GQAT server (`server/`): same process, same SQLite file, no extra dependencies.

- Web app: `GET /portal` (plain HTML/CSS/JS in `portal-ui/`, no build step).
- API: `/api/v1/*` (JSON). The AI brain API `/v1/*` takes the same extension session token (there are no licence keys).
- Self-serve accounts (sign-up in the extension, free scan, paid scan plans): see
  [Self-serve accounts, plans and payments](#self-serve-accounts-plans-and-payments) below.

## Self-serve accounts, plans and payments

One user database serves both the extension and the portal: an account created in either signs in to both.

**Sign-up** (`POST /api/v1/auth/register`, from the extension or the portal's "Create an account") creates, in one
transaction: the user (email normalized and unique, scrypt password), a personal workspace (organization) with the
user as owner, a subscription on the **Free** plan and a default project "My scans". A failed sign-up leaves nothing
behind. The extension then holds an **extension session**: a bearer token (`sne_…`) stored only in the extension's
private storage (30-day maximum, 14 days idle, revocable by signing out, password reset, or an admin disabling the
account); the server keeps only its hash. Portal sessions stay cookies; the two kinds are not interchangeable.

**Plans** are data, edited in the portal (Plans page); the extension and portal read them from `GET /api/v1/plans`.
Defaults (prices in INR, stored in paise):

| Plan | Price | Validity | URL scans |
|---|---:|---|---:|
| Free | ₹0 | one-time (given at sign-up) | 1 |
| Weekly | ₹599 | 7 days | 25 |
| Monthly | ₹1,599 | 30 days | 100 |
| Yearly | ₹9,999 | 365 days | 1,000 |

These are "scan plans" (`quotaMode: term`): N scans valid for D days from activation. The older organization plans
(Starter…Enterprise, `quotaMode: monthly`, manual billing) still work as before. New plans are created inactive.

**What counts as a scan**: one run of the extension on one target URL is one scan, however many pages it discovers.
The credit is reserved atomically when the scan starts (concurrency-safe, idempotent per `startKey`, so retries and
double clicks cannot spend two). Refused starts (no credits, expired, internal address, unconfirmed authorization,
validation errors) spend nothing; a scan that fails before inspecting any page gives its credit back.

**Purchases and renewals**: activation happens only after the server verifies the payment. Each activation starts a
new *term* with its own credit count, copied from the plan at that moment (later price or quota edits never change
what was bought). Renewal policy (per plan, "carry over", on by default): buying while a term is still valid adds
the unused credits to the new plan's credits, and a paid term's validity is extended from its current end date (free
time is never added). Credits of an expired term are not carried. Admins can also assign a plan manually (audited).

**Targets**: the user must confirm they own or may test the site; the confirmation adds the origin to their
workspace's authorized scope with an audited reason. In shared (non-personal) workspaces only members with
`scopes.manage` can authorize new sites. Loopback, private, link-local (including cloud metadata 169.254.169.254) and
internal-only hostnames are refused unless `ALLOW_PRIVATE_TARGETS=1` (development only; ignored when
`NODE_ENV=production`). While a scan runs, the extension reports progress and the server can tell it to stop.

**Payments** (`PAYMENT_PROVIDER`):

- `razorpay` — needs `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET` (server only) and `RAZORPAY_WEBHOOK_SECRET`. The server
  creates a Razorpay order; the checkout page (`/portal/checkout.html#<payment>.<one-time token>`, CSP limited to
  Razorpay) opens Razorpay Checkout; its result is verified on the server (HMAC-SHA256 of `order_id|payment_id` with
  the key secret). Configure the webhook URL `https://<portal>/api/v1/billing/webhooks/razorpay` for
  `payment.captured`, `order.paid`, `payment.failed` and `refund.processed`; webhooks are verified with the webhook
  secret over the raw body and processed once per event id. Whichever arrives first (checkout or webhook) activates
  the plan; the other is a no-op. Refunds mark the payment refunded and are left to an admin (credits are not removed
  automatically).
- `dev` — development only (refused when `NODE_ENV=production`): the checkout page offers "simulate successful /
  declined payment", signed and verified through the same path. No money moves.
- unset — purchases answer `503 payments_unavailable`; the extension and portal say payment is not available yet.

Card or bank details never reach GQAT. Payment records keep amounts, status, provider ids and a copy of the plan.

**Forgot password**: no email service is configured. "Forgot password" records the request for admins; an admin
creates a one-time, 24-hour reset link from the user's page in the portal (`#/reset/<token>`). Resetting signs the
user out everywhere.

**Self-serve API** (bearer `sne_…` from the extension, or the portal cookie):

| Method and path | Purpose |
|---|---|
| `POST /api/v1/auth/register` | `{ name, email, password, client: "extension" \| "portal" }` → token + account (extension) or cookie (portal) |
| `POST /api/v1/auth/extension/login` / `…/logout` | Extension sign-in (throttled like the portal) and sign-out |
| `POST /api/v1/auth/password-reset/request` / `…/complete` | Forgot-password request; set a new password with a reset token |
| `GET /api/v1/plans` | Active self-serve plans (public) |
| `GET /api/v1/account?orgId=` | Profile, workspace, plan, scans total/used/remaining, expiry, whether a scan may start and why not, recent scans |
| `POST /api/v1/account/scans` | `{ targetUrl, scopeOrigins?, modules, safety, startKey, authorizationConfirmed }` → reserves one scan |
| `POST /api/v1/account/scans/:id/events` / `…/finish` | Progress (reply says whether to continue) and the final result |
| `POST /api/v1/account/checkout` | `{ planId, orgId? }` → `{ checkoutPath }` (owner/admin only) |
| `GET /api/v1/account/payments` | The user's transactions |
| `POST /api/v1/checkout/session` / `verify` / `fail` / `dev-complete` | Used by the checkout page with the one-time checkout token |
| `POST /api/v1/billing/webhooks/razorpay` | Razorpay webhooks (signature required) |

Admin additions: `GET /api/v1/admin/users?plan=&subscription=&source=&nearLimit=1`, `GET /api/v1/admin/users/:id`,
`POST /api/v1/admin/users/:id/assign-plan`, `POST /api/v1/admin/users/:id/password-reset`, `GET /api/v1/admin/payments`,
`POST /api/v1/admin/plans` (create), and the overview's sign-ups, free vs paid, revenue, payments, scans, scans by plan
and workspaces near their limit.

Rate limits (per process): every counted action allows at most **five** per window — sign-up 5/hour per address,
scan starts 5/minute per user, checkouts 5/hour per user, reset requests 5/hour per address, payment verifications
5/hour per address, email tests 5/10 min per administrator. Sign-in is stricter: **three** failures per
email+address in 15 minutes.

**Limits of enforcement**: the server is the authority for accounts, plans, credits and which scans are recorded and
counted; a modified copy of the extension cannot obtain credits, plans or recorded scans it is not entitled to. The
rule-based engine itself runs in the user's own browser, so the server cannot physically stop a modified local copy
from testing a site; the account system governs the official extension, the record of scans and the hosted services.

## Outgoing email (SMTP)

Account email is configured in the portal under **Settings -> Email**, by a super admin or an operations admin
(`platform.settings.manage`; a security auditor may read it). The environment's `SMTP_*` variables are the starting
point and the fallback: with nothing saved they are used unchanged and shown read-only, and saved settings win from
then on. Changes apply to the next message without a restart, and "Revert to environment" deletes them.

What the page configures, and what the server does with it:

| Setting | Notes |
|---|---|
| Host, port | Any SMTP server; the port follows the encryption unless it is set on purpose |
| Encryption | `tls` (implicit, usually 465), `starttls` (usually 587), or `none` — refused unless the host is loopback or a private address, so a password never crosses the internet in the clear |
| Authentication | `auto` (PLAIN or LOGIN, whichever the server offers), `login`, `plain`, or `none` for a relay that authorises by address |
| Username, password | The password is encrypted with AES-256-GCM (see `SETTINGS_KEY` in README.md) and is never returned by the API: the page shows only whether one is set |
| Certificate verification | On by default; off only for an internal relay with a self-signed certificate |
| From name, From address, Reply-To | The From address is also the envelope sender |
| Timeout | Per SMTP conversation, 1–120 seconds |
| Operator address | Where sign-up and sign-in notices go; empty means none are sent |
| Which emails go out | A master switch plus one switch each for the welcome email, the sign-in alert and the operator notices |

Two tests sit beside the form. **Test connection** opens a real connection, greets the server, upgrades to TLS and
signs in, then quits without sending; it reports the greeting, what the server offers and whether the credentials
were accepted. **Send test email** sends one real message with the values on screen, saved or not. Both use the form
as it stands, are limited to five attempts per administrator every ten minutes, and are audited — with the mail
server's own error text as the reason when they fail, which is usually enough to find the mistake.

Every delivery attempt is recorded in `mail_log` (the newest 2000) and listed on the page: kind, recipient, subject,
server, result, the SMTP error and how long it took. Account email is queued and sent one message at a time in the
background, so a slow or failing mail server never delays a sign-up or a sign-in; a failure is logged and recorded,
never shown to the user. When email is on, an administrator's password-reset link is also emailed to the user
instead of only being shown on screen.

## Architecture

| Layer | Where | Responsibility |
|---|---|---|
| Control plane | `/portal` + `/api/v1/admin/*`, `/api/v1/orgs/*` | Administration, configuration, access control, quotas, reporting |
| Execution plane | GQAT Chrome extension | Runs the deterministic test engines in the user's browser |
| Shared services | `src/portal/portal.ts` | Authorization, tenant isolation, quota reservation, assessment lifecycle, usage ledger, audit |

```
browser (portal user) ──cookie──▶ src/portal/http.ts ──▶ Portal (portal.ts) ──▶ SQLite (schema.ts migrations)
extension ──Bearer installation token──▶ /api/v1/extension/*  ─┘
```

Every route goes through the `Portal` class, so the rules live in one place. Multi-step changes run in one SQLite
write transaction (`BEGIN IMMEDIATE`), which also serializes quota reservations across processes and connections.

### Files

| File | What |
|---|---|
| `src/portal/schema.ts` | Versioned migrations (`schema_migrations`), seed plans, append-only triggers |
| `src/portal/security.ts` | scrypt passwords, random tokens stored as SHA-256 hashes, origin normalization and matching |
| `src/portal/rbac.ts` | The permission matrix (the only place roles map to permissions) |
| `src/portal/portal.ts` | Business rules |
| `src/portal/settings.ts` | Platform settings kept in the database (the SMTP configuration), secrets encrypted at rest, the mail log |
| `src/mailer.ts` | The SMTP client (implicit TLS, STARTTLS or none; PLAIN, LOGIN or no authentication) and the send queue |
| `src/portal/notify.ts` | The account emails themselves (welcome, sign-in alert, operator notice, test message) |
| `src/portal/http.ts` | Routes, sessions, CSRF, login throttling, extension token auth, static UI with CSP |
| `portal-ui/` | The web app |
| `scripts/create-admin.ts` | Creates a platform admin (there is no public sign-up) |
| `test/portal.test.ts`, `test/portal-http.test.ts` | Business-rule and HTTP tests |
| `test/mail-settings.test.ts` | The SMTP conversation against a mock mail server, the settings, and their routes |

## Roles and permissions

Handlers ask for a permission, never a role name. Organization roles act inside one organization; platform roles
act only in the platform-admin context. A customer role never grants platform access, and vice versa.

| Organization permission | owner | admin | lead | tester | viewer |
|---|:-:|:-:|:-:|:-:|:-:|
| organizations.read, assessments.read, findings.read, usage.read, subscriptions.read | ✓ | ✓ | ✓ | ✓ | ✓ |
| assessments.execute | ✓ | ✓ | ✓ | ✓ | |
| projects.manage, scopes.manage, reports.export | ✓ | ✓ | ✓ | | |
| organizations.update, members.invite, members.manage, installations.manage, audit.read | ✓ | ✓ | | | |

| Platform permission | super_admin | operations_admin | billing_admin | security_auditor |
|---|:-:|:-:|:-:|:-:|
| platform.organizations.read | ✓ | ✓ | ✓ | ✓ |
| platform.users.read | ✓ | ✓ | | ✓ |
| platform.usage.read | ✓ | ✓ | ✓ | |
| platform.assessments.read | ✓ | ✓ | | |
| platform.settings.read | ✓ | ✓ | | ✓ |
| platform.settings.manage | ✓ | ✓ | | |
| platform.organizations.manage, platform.users.manage, platform.quota.override | ✓ | ✓ | | |
| platform.subscriptions.manage | ✓ | | ✓ | |
| platform.audit.read | ✓ | | | ✓ |
| platform.plans.manage, platform.admins.manage | ✓ | | | |

Extra rules, enforced in `portal.ts`:

- Nobody can change their own organization role or platform role, or disable their own account.
- You can only invite, change or remove members below your own role, and only grant roles below your own.
- Ownership moves only through "transfer ownership" (owner only); the owner cannot be removed.
- Non-members asking for an organization get `404`, so other tenants' existence is not revealed.
- Writes in a suspended organization get `423 organization_suspended`; reads still work.
- Disabling a user or changing their platform role revokes all their sessions.

## Plans, subscriptions and quotas

Four plans are seeded (Starter, Professional, Business, Enterprise) with editable limits: members, projects,
assessments per month, assessments at once, retention days, modules, export, trial days. Prices start **unset**;
a super admin sets them. Each edit bumps the plan's version and is audited with before/after values.

Subscription status is computed when read, so no background job is needed:
`trialing | active | past_due` until the period end, then `grace` for `grace_days`, then `expired`;
`cancelled` is explicit. New assessments are allowed in `trialing`, `active`, `past_due` and `grace`.
Billing is **manual** (no payment provider is integrated): platform admins change plan, status and period end.

### Metering policy

- The usage period is the UTC calendar month.
- **One billable unit: an assessment.** At start, one assessment of quota is *reserved* atomically (in the same
  transaction that checks the limit). At the end:
  - it inspected **at least one page** (completed, interrupted or cancelled) → the reservation is *consumed* and one
    billable `assessment.billed` event is written;
  - it **failed or stopped before any page** → the reservation is *released*; an `assessment.not_billed` event is
    written (not billable).
- Quota used = held + consumed reservations this period. Limit = plan quota + unexpired overrides.
- Concurrency = held reservations (running assessments) against the plan's "at once" limit.
- Assessments with no activity for 120 minutes are marked `interrupted` and metered by the same rule.
- `assessment.started` and `pages.inspected` are recorded for reporting only (not billable).
- The ledger (`usage_events`) is append-only (database triggers) and every event has a unique idempotency key, so a
  retried request cannot count twice. Corrections are new rows that reference the original (`adjustment_of`).
- Quota overrides need a reason and an expiry date and are audited.

## Assessment lifecycle (extension contract)

States: `running → completed | failed | cancelled | interrupted`, and `blocked` for refused starts. Terminal states
have no further transitions; anything else gets `409 invalid_transition`.

| Call | Purpose |
|---|---|
| `GET /api/v1/extension/policy?version=` | Organization status, subscription, allowed modules, quota, projects with authorized origins and the maximum safety level per project. Records the installation's last check-in and version. |
| `POST /api/v1/extension/assessments` | `{ projectId, targetUrl, modules[], safety, startKey, extensionVersion? }`. Checks organization, subscription, plan modules, target origin against the project's scope, production safety limit (production projects: at most `standard`), quota and concurrency, then reserves quota. Same `startKey` returns the same assessment. Refusals are stored as `blocked` with a reason code and return 402/403/429. |
| `POST /api/v1/extension/assessments/:id/events` | `{ idempotencyKey, type: progress \| page \| finding \| log, data }`. `page` events are re-checked against the **current** scope and organization status; the reply `{ accepted, continue, reason }` tells the extension to stop when it may not continue. |
| `POST /api/v1/extension/assessments/:id/finish` | `{ status, pages?, actions?, findings?: { critical, major, minor, info }, error? }`. Repeating the same final status is a no-op. |

The installation token (`sni_inst_…`) is created in the portal (Extension page), shown once, stored only as a hash,
and can be revoked. The extension itself is **not yet wired** to these endpoints (see Remaining work).

## API overview

All responses are JSON. Errors: `{ "error": { "code", "message", "correlationId" } }`; every response carries
`X-Correlation-Id`, which is also written to audit events made by that request.

- Auth: `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`,
  `POST /api/v1/invitations/inspect`, `POST /api/v1/invitations/accept`
- Platform: `GET /api/v1/admin/overview?days=`, `GET|POST /api/v1/admin/organizations`,
  `GET /api/v1/admin/organizations/:id`, `POST …/:id/status`, `POST …/:id/subscription`, `POST …/:id/quota-overrides`,
  `GET /api/v1/admin/users`, `POST /api/v1/admin/users/:id/status`, `POST …/:id/platform-role`,
  `GET /api/v1/admin/plans`, `PATCH /api/v1/admin/plans/:id`, `GET /api/v1/admin/assessments`, `GET /api/v1/admin/audit`
- Platform settings (email): `GET|PATCH /api/v1/admin/settings/email`, `POST …/email/test` (connect and sign in,
  sending nothing), `POST …/email/test-send` (one real message), `POST …/email/revert`, `GET …/email/log`
- Workspace (`/api/v1/orgs/:orgId/…`): `overview`, `members` (GET; `PATCH members/:userId`; `POST members/:userId/remove`;
  `POST members/:userId/transfer-ownership`), `invitations` (GET, POST, `POST :id/revoke`), `projects` (GET, POST,
  `POST :projectId/archive`, `POST :projectId/scopes`, `POST :projectId/scopes/:scopeId/remove`), `installations`
  (GET, POST, `POST :id/revoke`), `assessments` (GET, `POST :id/cancel`), `usage?period=`, `subscription`, `audit`
- Extension: see the lifecycle table above.

Lists take `limit` (max 100) and `offset`. Request bodies are validated with zod; unknown plan fields are refused.

## Security

- **Sessions**: random 256-bit token in an `HttpOnly; SameSite=Strict` cookie (`Secure` when `PORTAL_ORIGIN` is
  https or `COOKIE_SECURE=1`); stored as a SHA-256 hash; 12-hour idle and 7-day absolute expiry; revoked on sign-out,
  disable and platform-role change.
- **CSRF**: cookie-authenticated writes must send `X-SN-CSRF: 1` (a cross-site form cannot) and, when the browser sends
  `Origin`, it must equal the portal's origin.
- **Passwords**: scrypt (N=16384, r=8, p=1), at least 12 characters and not a single character class. Sign-in errors
  never reveal whether the email exists (an unknown email costs the same scrypt work). At most 3 failed attempts per
  email and address in 15 minutes; the fourth is refused with `429` whether or not the password is right. The count
  is per email and address together, so one attacker cannot lock another person out of their account.
- **Invitations**: 256-bit single-use tokens, stored hashed, expire after 7 days, revocable; seats count pending
  invitations. No email service is configured: the inviter copies the one-time link. The token travels in the URL
  fragment, so it never reaches server logs.
- **Tenant isolation**: every workspace query is scoped by the organization of the caller's membership; objects of
  another organization answer 404. SQLite has no row-level security; isolation is enforced in `portal.ts` and covered
  by tests.
- **Audit**: `audit_events` is append-only (UPDATE/DELETE raise an error), with actor, role, organization, action,
  resource, outcome, reason, correlation id and before/after details (no secrets). Denied sign-ins and refused
  assessment starts are recorded too.
- **Web app**: CSP `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'…`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `nosniff`. All API data is rendered as text nodes.
- No card data, payment credentials or plaintext passwords/tokens are stored.

## Run

```sh
cd server
npm install
npm run create-admin -- you@company.com "Your Name"   # prints a one-time password
npm start                                             # http://127.0.0.1:8787/portal
npm test && npm run typecheck
```

See `.env.example` for configuration. In production run behind a TLS proxy and set `PORTAL_ORIGIN` to the public
https origin (this also turns on `Secure` cookies), and `HOST=0.0.0.0` inside a container.

### Backup and recovery

The database is one SQLite file (`DATABASE_PATH`, WAL mode). Take consistent online backups with the SQLite CLI:
`sqlite3 data/netras.db ".backup 'backup-YYYYMMDD.db'"` (or `VACUUM INTO`). Keep backups encrypted and off the host.
To restore: stop the service, replace the file (and remove any `-wal`/`-shm` files), start the service; migrations
already applied are skipped. Test a restore regularly.

## Tests (what is verified)

Email: the SMTP conversation against a mock mail server (AUTH LOGIN, AUTH PLAIN, no authentication, a rejected
password, a refused connection, multi-line replies, the envelope and both body parts), that a queued message never
throws into the caller, that saved settings override the environment and reverting goes back to it, that an omitted
password keeps the stored one, that the password is in no API answer and in no audit entry, that incomplete or
unsafe settings are refused, and that only the right platform roles can read and change them.

`npm test` runs 125 tests (26 for the portal), including: tenant isolation over the API and in the rules; no
self-elevation; invitation single use and expiry; seats; plan validation and versioning; module, scope, production
safety, suspension and subscription checks at start; quota exhaustion and overrides; concurrency limit; a **real race**
(6 worker threads with separate connections, 30 simultaneous starts against a quota of 7 → exactly 7 succeed);
idempotent starts, events, completion and ledger keys; valid transitions only; the metering policy; scope re-checks
during a run; grace and expiry; stale-run interruption; revoked installation tokens; append-only audit and ledger;
session idle expiry and revocation; sign-in throttling; CSRF and foreign-origin refusal; CSP headers; dashboard numbers
matching records. The web app was also driven end to end in headless Chrome.

## Remaining work (not built yet)

- **Extension integration**: the extension signs in with a user account (no licence keys). For organization
  installations it still needs an installation-token setting,
  and calls to `policy`, `assessments`, `events` and `finish` (the contract above is implemented and tested).
- Findings and evidence storage in the portal (today only severity counts are stored), finding lifecycle, report
  export from the portal, retention enforcement.
- Payment provider and invoices (billing is manual records only), notifications and email delivery,
  rule-pack versioning and release, platform health metrics, SSO/MFA, pause/resume of assessments,
  organization-level policy overrides, data export and deletion workflows.
- Multi-process deployments need a shared rate limiter (sign-in throttling is per process).
