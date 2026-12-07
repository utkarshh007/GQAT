// Portal database schema, as ordered migrations recorded in schema_migrations. Each migration runs once, inside a
// transaction. Never edit a released migration: add a new one.
import type { DatabaseSync } from "node:sqlite";

export const MODULES = ["explore", "functional", "ui", "api", "audit", "security", "monkey"] as const;
export type Module = (typeof MODULES)[number];

const MIGRATIONS: { version: number; name: string; sql: string }[] = [
  {
    version: 1,
    name: "portal core",
    sql: `
CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  platform_role TEXT CHECK (platform_role IN ('super_admin', 'operations_admin', 'billing_admin', 'security_auditor')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at TEXT NOT NULL,
  last_login_at TEXT
);
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE TABLE organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at TEXT NOT NULL,
  created_by TEXT REFERENCES users(id)
);
CREATE TABLE memberships (
  org_id TEXT NOT NULL REFERENCES organizations(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'lead', 'tester', 'viewer')),
  created_at TEXT NOT NULL,
  PRIMARY KEY (org_id, user_id)
);
CREATE INDEX memberships_user ON memberships(user_id);
CREATE TABLE invitations (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  email TEXT NOT NULL COLLATE NOCASE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'lead', 'tester', 'viewer')),
  invited_by TEXT REFERENCES users(id),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  accepted_at TEXT,
  revoked_at TEXT
);
CREATE INDEX invitations_org ON invitations(org_id);
CREATE TABLE plans (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  price_monthly_cents INTEGER,
  currency TEXT NOT NULL DEFAULT 'USD',
  max_users INTEGER NOT NULL,
  max_projects INTEGER NOT NULL,
  assessments_per_month INTEGER NOT NULL,
  max_concurrent INTEGER NOT NULL,
  retention_days INTEGER NOT NULL,
  modules TEXT NOT NULL,
  export_allowed INTEGER NOT NULL DEFAULT 1,
  trial_days INTEGER NOT NULL DEFAULT 0,
  version INTEGER NOT NULL DEFAULT 1,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE subscriptions (
  org_id TEXT PRIMARY KEY REFERENCES organizations(id),
  plan_id TEXT NOT NULL REFERENCES plans(id),
  status TEXT NOT NULL CHECK (status IN ('trialing', 'active', 'past_due', 'cancelled')),
  period_start TEXT NOT NULL,
  period_end TEXT NOT NULL,
  grace_days INTEGER NOT NULL DEFAULT 7,
  billing TEXT NOT NULL DEFAULT 'manual',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE quota_overrides (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  extra_assessments INTEGER NOT NULL CHECK (extra_assessments > 0),
  reason TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_by TEXT REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE TABLE projects (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL CHECK (environment IN ('development', 'qa', 'staging', 'production')),
  created_by TEXT REFERENCES users(id),
  created_at TEXT NOT NULL,
  archived_at TEXT
);
CREATE INDEX projects_org ON projects(org_id);
CREATE TABLE project_scopes (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id),
  org_id TEXT NOT NULL REFERENCES organizations(id),
  origin TEXT NOT NULL,
  include_subdomains INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL,
  created_by TEXT REFERENCES users(id),
  created_at TEXT NOT NULL,
  removed_at TEXT,
  removed_by TEXT REFERENCES users(id)
);
CREATE INDEX project_scopes_project ON project_scopes(project_id);
CREATE TABLE installations (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  label TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  created_by TEXT REFERENCES users(id),
  created_at TEXT NOT NULL,
  last_seen_at TEXT,
  extension_version TEXT,
  revoked_at TEXT
);
CREATE INDEX installations_org ON installations(org_id);
CREATE TABLE assessments (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  project_id TEXT NOT NULL REFERENCES projects(id),
  installation_id TEXT REFERENCES installations(id),
  target_origin TEXT NOT NULL,
  modules TEXT NOT NULL,
  safety TEXT NOT NULL CHECK (safety IN ('safe', 'standard', 'full')),
  status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'cancelled', 'interrupted', 'blocked')),
  block_reason TEXT,
  extension_version TEXT,
  start_key TEXT NOT NULL,
  last_activity_at TEXT NOT NULL,
  pages INTEGER NOT NULL DEFAULT 0,
  actions INTEGER NOT NULL DEFAULT 0,
  findings_critical INTEGER NOT NULL DEFAULT 0,
  findings_major INTEGER NOT NULL DEFAULT 0,
  findings_minor INTEGER NOT NULL DEFAULT 0,
  findings_info INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  created_at TEXT NOT NULL,
  ended_at TEXT,
  UNIQUE (installation_id, start_key)
);
CREATE INDEX assessments_org ON assessments(org_id, created_at);
CREATE TABLE assessment_events (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id),
  org_id TEXT NOT NULL REFERENCES organizations(id),
  type TEXT NOT NULL,
  data TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  at TEXT NOT NULL,
  UNIQUE (assessment_id, idempotency_key)
);
CREATE TABLE usage_reservations (
  assessment_id TEXT PRIMARY KEY REFERENCES assessments(id),
  org_id TEXT NOT NULL REFERENCES organizations(id),
  period TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('held', 'consumed', 'released')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX usage_reservations_org ON usage_reservations(org_id, period, status);
CREATE TABLE usage_events (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  project_id TEXT,
  assessment_id TEXT,
  installation_id TEXT,
  type TEXT NOT NULL,
  quantity INTEGER NOT NULL,
  unit TEXT NOT NULL,
  billable INTEGER NOT NULL,
  period TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  adjustment_of TEXT REFERENCES usage_events(id),
  reason TEXT,
  at TEXT NOT NULL
);
CREATE INDEX usage_events_org ON usage_events(org_id, period);
CREATE TABLE audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  actor_id TEXT,
  actor_label TEXT NOT NULL,
  actor_role TEXT,
  org_id TEXT,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
  reason TEXT,
  correlation_id TEXT,
  details TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_events_org ON audit_events(org_id, seq);
-- The audit trail and the usage ledger are append-only: corrections are new rows.
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER usage_events_no_update BEFORE UPDATE ON usage_events BEGIN SELECT RAISE(ABORT, 'usage events are append-only'); END;
CREATE TRIGGER usage_events_no_delete BEFORE DELETE ON usage_events BEGIN SELECT RAISE(ABORT, 'usage events are append-only'); END;
`,
  },
  {
    version: 2,
    name: "self-serve accounts, term plans, payments",
    sql: `
-- Plans: 'monthly' plans give assessments_per_month each calendar month (organizations, manual billing);
-- 'term' plans give scan_quota scans valid for validity_days from purchase (self-serve, paid in the extension).
ALTER TABLE plans ADD COLUMN quota_mode TEXT NOT NULL DEFAULT 'monthly' CHECK (quota_mode IN ('monthly', 'term'));
ALTER TABLE plans ADD COLUMN validity_days INTEGER NOT NULL DEFAULT 30;
ALTER TABLE plans ADD COLUMN scan_quota INTEGER NOT NULL DEFAULT 0;
ALTER TABLE plans ADD COLUMN billing_interval TEXT NOT NULL DEFAULT 'month';
ALTER TABLE plans ADD COLUMN self_serve INTEGER NOT NULL DEFAULT 0;
ALTER TABLE plans ADD COLUMN is_free INTEGER NOT NULL DEFAULT 0;
ALTER TABLE plans ADD COLUMN carry_over INTEGER NOT NULL DEFAULT 1;
ALTER TABLE plans ADD COLUMN sort INTEGER NOT NULL DEFAULT 100;
-- Term subscriptions keep their own copy of what was bought, so later plan edits never change them.
ALTER TABLE subscriptions ADD COLUMN credits_total INTEGER;
-- Each activation starts a new term; reservations record the term they count against.
ALTER TABLE subscriptions ADD COLUMN term_id TEXT;
ALTER TABLE usage_reservations ADD COLUMN term_id TEXT;
CREATE INDEX usage_reservations_term ON usage_reservations(term_id, status);
ALTER TABLE subscriptions ADD COLUMN plan_snapshot TEXT;
ALTER TABLE users ADD COLUMN signup_source TEXT NOT NULL DEFAULT 'invitation';
ALTER TABLE organizations ADD COLUMN personal_owner_id TEXT REFERENCES users(id);
CREATE UNIQUE INDEX organizations_personal ON organizations(personal_owner_id) WHERE personal_owner_id IS NOT NULL;
ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'portal';
ALTER TABLE assessments ADD COLUMN plan_id TEXT;
ALTER TABLE installations ADD COLUMN user_id TEXT REFERENCES users(id);
CREATE UNIQUE INDEX installations_user ON installations(org_id, user_id) WHERE user_id IS NOT NULL;
CREATE TABLE payments (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  plan_id TEXT NOT NULL REFERENCES plans(id),
  plan_snapshot TEXT NOT NULL,
  provider TEXT NOT NULL,
  provider_order_id TEXT UNIQUE,
  provider_payment_id TEXT UNIQUE,
  checkout_token_hash TEXT NOT NULL UNIQUE,
  amount INTEGER NOT NULL CHECK (amount >= 0),
  currency TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('created', 'paid', 'failed', 'cancelled', 'refunded')),
  failure_reason TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  paid_at TEXT
);
CREATE INDEX payments_org ON payments(org_id, created_at);
CREATE TABLE webhook_events (
  provider TEXT NOT NULL,
  event_id TEXT NOT NULL,
  type TEXT NOT NULL,
  received_at TEXT NOT NULL,
  outcome TEXT NOT NULL,
  PRIMARY KEY (provider, event_id)
);
CREATE TABLE password_resets (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES users(id),
  created_by TEXT REFERENCES users(id),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT
);
`,
  },
  {
    version: 3,
    name: "company on sign-up",
    sql: `
-- What a self-serve user gives about themselves at sign-up besides name and email (optional).
ALTER TABLE users ADD COLUMN company TEXT;
`,
  },
  {
    version: 4,
    name: "platform settings and the mail log",
    sql: `
-- Platform settings a super admin edits in the portal instead of the environment. One row per settings group,
-- holding JSON; secrets inside it are encrypted (see portal/settings.ts). No row means "use the environment".
CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT REFERENCES users(id),
  updated_by_label TEXT
);
-- Every delivery attempt: what was sent, to whom, and the SMTP error when it failed. Trimmed to the newest 2000.
CREATE TABLE mail_log (
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  kind TEXT NOT NULL,
  to_email TEXT NOT NULL,
  subject TEXT NOT NULL,
  host TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('sent', 'failed')),
  error TEXT,
  ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX mail_log_at ON mail_log(at);
`,
  },
];

/** Self-serve plans (prices in paise, INR). Defaults only: every value is editable in the portal. */
const SEED_TERM_PLANS = [
  { id: "plan_free", name: "Free", description: "Try SpiderNetra: one URL scan.", price: 0, interval: "one_time", days: 3650, scans: 1, free: 1, sort: 0 },
  { id: "plan_weekly", name: "Weekly", description: "25 URL scans for 7 days.", price: 59900, interval: "week", days: 7, scans: 25, free: 0, sort: 10 },
  { id: "plan_monthly", name: "Monthly", description: "100 URL scans for 30 days.", price: 159900, interval: "month", days: 30, scans: 100, free: 0, sort: 20 },
  { id: "plan_yearly", name: "Yearly", description: "1,000 URL scans for 365 days.", price: 999900, interval: "year", days: 365, scans: 1000, free: 0, sort: 30 },
];

/** Default plans, created once. Limits are editable by a platform admin; prices start unset (no invented prices). */
const SEED_PLANS = [
  { id: "plan_starter", name: "Starter", description: "Small teams: basic QA and site audit.", users: 3, projects: 2, assessments: 20, concurrent: 1, retention: 30, modules: ["explore", "functional", "ui", "audit"], export: 1, trial: 14 },
  { id: "plan_professional", name: "Professional", description: "All testing modules, more assessments and members.", users: 10, projects: 10, assessments: 200, concurrent: 2, retention: 90, modules: [...MODULES], export: 1, trial: 14 },
  { id: "plan_business", name: "Business", description: "Larger quotas and history for whole organizations.", users: 50, projects: 50, assessments: 1000, concurrent: 5, retention: 365, modules: [...MODULES], export: 1, trial: 0 },
  { id: "plan_enterprise", name: "Enterprise", description: "Custom entitlements, set per customer.", users: 500, projects: 500, assessments: 10000, concurrent: 20, retention: 730, modules: [...MODULES], export: 1, trial: 0 },
];

export function migrate(db: DatabaseSync, now: () => Date): void {
  db.exec("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)");
  const done = new Set((db.prepare("SELECT version FROM schema_migrations").all() as { version: number }[]).map((r) => r.version));
  for (const m of MIGRATIONS) {
    if (done.has(m.version)) continue;
    db.exec("BEGIN IMMEDIATE");
    try {
      db.exec(m.sql);
      if (m.version === 1) {
        const at = now().toISOString();
        const ins = db.prepare("INSERT INTO plans (id, name, description, max_users, max_projects, assessments_per_month, max_concurrent, retention_days, modules, export_allowed, trial_days, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
        for (const p of SEED_PLANS) ins.run(p.id, p.name, p.description, p.users, p.projects, p.assessments, p.concurrent, p.retention, JSON.stringify(p.modules), p.export, p.trial, at, at);
      }
      if (m.version === 2) {
        const at = now().toISOString();
        const ins = db.prepare("INSERT INTO plans (id, name, description, price_monthly_cents, currency, max_users, max_projects, assessments_per_month, max_concurrent, retention_days, modules, export_allowed, trial_days, quota_mode, validity_days, scan_quota, billing_interval, self_serve, is_free, sort, created_at, updated_at) VALUES (?, ?, ?, ?, 'INR', 1, 3, 0, 1, 90, ?, 1, 0, 'term', ?, ?, ?, 1, ?, ?, ?, ?)");
        for (const p of SEED_TERM_PLANS) ins.run(p.id, p.name, p.description, p.price, JSON.stringify([...MODULES]), p.days, p.scans, p.interval, p.free, p.sort, at, at);
      }
      db.prepare("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)").run(m.version, m.name, now().toISOString());
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
  }
}

export const LATEST_MIGRATION = MIGRATIONS[MIGRATIONS.length - 1]!.version;
