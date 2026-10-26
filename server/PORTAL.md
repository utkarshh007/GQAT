# SpiderNetra Operations Portal

The control plane for SpiderNetra: organizations, users and roles, plans and subscriptions, usage and quotas,
projects and authorized origins, extension installations, assessments and an append-only audit log. It is part of
the Netras service (`server/`): same process, same SQLite file, no extra dependencies.

- Web app: `GET /portal` (plain HTML/CSS/JS in `portal-ui/`, no build step).
- API: `/api/v1/*` (JSON). The older licence API `/v1/*` is unchanged.

## Architecture

| Layer | Where | Responsibility |
|---|---|---|
| Control plane | `/portal` + `/api/v1/admin/*`, `/api/v1/orgs/*` | Administration, configuration, access control, quotas, reporting |
| Execution plane | SpiderNetra Chrome extension | Runs the deterministic test engines in the user's browser |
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
| `src/portal/http.ts` | Routes, sessions, CSRF, login throttling, extension token auth, static UI with CSP |
| `portal-ui/` | The web app |
| `scripts/create-admin.ts` | Creates a platform admin (there is no public sign-up) |
| `test/portal.test.ts`, `test/portal-http.test.ts` | Business-rule and HTTP tests |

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
  never reveal whether the email exists (an unknown email costs the same scrypt work). At most 10 failed attempts per
  email and address in 15 minutes.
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

`npm test` runs 125 tests (26 for the portal), including: tenant isolation over the API and in the rules; no
self-elevation; invitation single use and expiry; seats; plan validation and versioning; module, scope, production
safety, suspension and subscription checks at start; quota exhaustion and overrides; concurrency limit; a **real race**
(6 worker threads with separate connections, 30 simultaneous starts against a quota of 7 → exactly 7 succeed);
idempotent starts, events, completion and ledger keys; valid transitions only; the metering policy; scope re-checks
during a run; grace and expiry; stale-run interruption; revoked installation tokens; append-only audit and ledger;
session idle expiry and revocation; sign-in throttling; CSRF and foreign-origin refusal; CSP headers; dashboard numbers
matching records. The web app was also driven end to end in headless Chrome.

## Remaining work (not built yet)

- **Extension integration**: the extension still uses the `/v1` licence API. It needs an installation-token setting,
  and calls to `policy`, `assessments`, `events` and `finish` (the contract above is implemented and tested).
- Findings and evidence storage in the portal (today only severity counts are stored), finding lifecycle, report
  export from the portal, retention enforcement.
- Payment provider and invoices (billing is manual records only), notifications and email delivery,
  rule-pack versioning and release, platform health metrics, SSO/MFA, pause/resume of assessments,
  organization-level policy overrides, data export and deletion workflows.
- Multi-process deployments need a shared rate limiter (sign-in throttling is per process).
