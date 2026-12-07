// SpiderNetra Operations Portal: the business rules. Every HTTP route goes through this class, so authorization,
// tenant isolation, quotas, the assessment lifecycle and the audit trail are enforced in one place. Multi-step
// changes run in a single SQLite write transaction (BEGIN IMMEDIATE), which also serializes quota reservations.
import type { DatabaseSync } from "node:sqlite";
import { ORG_RANK, orgCan, platformCan, PLATFORM_ROLES, type OrgRole, type Permission, type PlatformRole, ORG_ROLES, ORG_MATRIX, PLATFORM_MATRIX } from "./rbac.ts";
import { MODULES, migrate, type Module } from "./schema.ts";
import type { DevProvider, PaymentProvider } from "./payments.ts";
import { hashPassword, isRestrictedHost, newId, newToken, normalizeOrigin, originAuthorized, passwordProblem, sha256, verifyPassword, type ScopeRule } from "./security.ts";
import { conflict, forbidden, invalid, notFound, PortalError } from "./errors.ts";
import { type MailPatch, type MailSettingsView, Settings } from "./settings.ts";
import type { MailConfig, MailResult } from "../mailer.ts";

export { PortalError } from "./errors.ts";

export type User = { id: string; email: string; name: string; platformRole: PlatformRole | null; status: "active" | "disabled"; createdAt: string; lastLoginAt: string | null };
export type Installation = { id: string; orgId: string; label: string; tokenPrefix: string; createdAt: string; lastSeenAt: string | null; extensionVersion: string | null; revokedAt: string | null };
export type Actor = { kind: "user"; user: User; role?: string } | { kind: "installation"; installation: Installation } | { kind: "system"; label: string };

export type SubscriptionStatus = "trialing" | "active" | "past_due" | "grace" | "expired" | "cancelled" | "none";
export type AssessmentStatus = "running" | "completed" | "failed" | "cancelled" | "interrupted" | "blocked";
const TERMINAL: AssessmentStatus[] = ["completed", "failed", "cancelled", "interrupted", "blocked"];

/** Allowed lifecycle transitions; anything else is refused. */
export const TRANSITIONS: Record<AssessmentStatus, AssessmentStatus[]> = {
  running: ["completed", "failed", "cancelled", "interrupted"],
  completed: [],
  failed: [],
  cancelled: [],
  interrupted: [],
  blocked: [],
};

type Row = Record<string, any>;

export type PlanPatch = Partial<{
  name: string; description: string; price: number | null; currency: string; maxUsers: number; maxProjects: number; assessmentsPerMonth: number; maxConcurrent: number; retentionDays: number; modules: Module[];
  exportAllowed: boolean; trialDays: number; active: boolean; quotaMode: "monthly" | "term"; validityDays: number; scanQuota: number; billingInterval: string; selfServe: boolean; isFree: boolean; carryOver: boolean; sort: number;
}>;

export type PortalOptions = {
  now?: () => Date;
  sessionIdleHours?: number;
  sessionMaxDays?: number;
  extensionSessionDays?: number;
  extensionIdleDays?: number;
  inviteDays?: number;
  staleAssessmentMinutes?: number;
  /** Allow self-serve scans of loopback/private/internal hosts (local development only). */
  allowPrivateTargets?: boolean;
  payments?: PaymentProvider | null;
  /** Outgoing email as the environment configures it: the fallback until a platform admin saves settings in the portal. */
  envMail?: MailConfig;
  /** Operator notice address from the environment (NOTIFY_EMAIL). */
  envNotifyEmail?: string;
  /** Key for secrets at rest (SETTINGS_KEY); unset: a generated key kept in the database. */
  settingsKey?: string;
};

const DAY = 86_400_000;

export type Plan = ReturnType<Portal["planView"]>;

export class Portal {
  readonly db: DatabaseSync;
  readonly now: () => Date;
  /** The current request's correlation id, set by the HTTP layer just before a (synchronous) call. */
  correlationId: string | null = null;
  private readonly opts: Required<Omit<PortalOptions, "now" | "payments" | "envMail" | "envNotifyEmail" | "settingsKey">>;
  readonly payments: PaymentProvider | null;
  /** Platform settings (outgoing email and the mail log), kept in the database with the environment as the fallback. */
  readonly settings: Settings;

  constructor(db: DatabaseSync, opts: PortalOptions = {}) {
    this.db = db;
    this.now = opts.now ?? (() => new Date());
    this.payments = opts.payments ?? null;
    this.opts = {
      sessionIdleHours: opts.sessionIdleHours ?? 12,
      sessionMaxDays: opts.sessionMaxDays ?? 7,
      extensionSessionDays: opts.extensionSessionDays ?? 30,
      extensionIdleDays: opts.extensionIdleDays ?? 14,
      inviteDays: opts.inviteDays ?? 7,
      staleAssessmentMinutes: opts.staleAssessmentMinutes ?? 120,
      allowPrivateTargets: opts.allowPrivateTargets ?? false,
    };
    db.exec("PRAGMA foreign_keys = ON");
    migrate(db, this.now);
    this.settings = new Settings(db, this.now, { key: opts.settingsKey, envMail: opts.envMail, envNotifyEmail: opts.envNotifyEmail });
  }

  private iso(offsetMs = 0): string {
    return new Date(this.now().getTime() + offsetMs).toISOString();
  }

  /** The usage period: the UTC calendar month. */
  period(d = this.now()): string {
    return d.toISOString().slice(0, 7);
  }

  private tx<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const out = fn();
      this.db.exec("COMMIT");
      return out;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  private one(sql: string, ...p: unknown[]): Row | undefined {
    return this.db.prepare(sql).get(...(p as any[])) as Row | undefined;
  }
  private all(sql: string, ...p: unknown[]): Row[] {
    return this.db.prepare(sql).all(...(p as any[])) as Row[];
  }
  private run(sql: string, ...p: unknown[]): number {
    return Number(this.db.prepare(sql).run(...(p as any[])).changes);
  }

  // ---------------------------------------------------------------- audit

  audit(actor: Actor, e: { action: string; resourceType: string; resourceId?: string | null; orgId?: string | null; outcome?: "success" | "denied" | "failure"; reason?: string | null; correlationId?: string | null; details?: Record<string, unknown> }): void {
    const label = actor.kind === "user" ? actor.user.email : actor.kind === "installation" ? `installation ${actor.installation.label} (${actor.installation.id})` : actor.label;
    const id = actor.kind === "user" ? actor.user.id : actor.kind === "installation" ? actor.installation.id : null;
    const role = actor.kind === "user" ? (actor.role ?? actor.user.platformRole ?? null) : actor.kind;
    this.run(
      "INSERT INTO audit_events (at, actor_id, actor_label, actor_role, org_id, action, resource_type, resource_id, outcome, reason, correlation_id, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      this.iso(), id, label, role, e.orgId ?? null, e.action, e.resourceType, e.resourceId ?? null, e.outcome ?? "success", e.reason ?? null, e.correlationId ?? this.correlationId, JSON.stringify(e.details ?? {}),
    );
  }

  listAudit(f: { orgId?: string; limit?: number; before?: number; action?: string }): Row[] {
    const where: string[] = [];
    const p: unknown[] = [];
    if (f.orgId) where.push("org_id = ?"), p.push(f.orgId);
    if (f.action) where.push("action LIKE ?"), p.push(`${f.action}%`);
    if (f.before) where.push("seq < ?"), p.push(f.before);
    const rows = this.all(`SELECT * FROM audit_events ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY seq DESC LIMIT ?`, ...p, Math.min(200, f.limit ?? 50));
    return rows.map((r) => ({ seq: r.seq, at: r.at, actor: r.actor_label, actorRole: r.actor_role, orgId: r.org_id, action: r.action, resourceType: r.resource_type, resourceId: r.resource_id, outcome: r.outcome, reason: r.reason, details: JSON.parse(r.details) }));
  }

  // ---------------------------------------------------------------- users and sessions

  private toUser(r: Row): User {
    return { id: r.id, email: r.email, name: r.name, platformRole: r.platform_role ?? null, status: r.status, createdAt: r.created_at, lastLoginAt: r.last_login_at ?? null };
  }

  userById(id: string): User | null {
    const r = this.one("SELECT * FROM users WHERE id = ?", id);
    return r ? this.toUser(r) : null;
  }

  /** Creates a user. Used by the bootstrap script and by invitation acceptance (never by self sign-up). */
  createUser(input: { email: string; name: string; password: string; platformRole?: PlatformRole | null }): User {
    const email = input.email.trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 254) throw invalid("enter a valid email address");
    const name = input.name.trim();
    if (!name || name.length > 120) throw invalid("name must be 1-120 characters");
    const problem = passwordProblem(input.password);
    if (problem) throw invalid(problem);
    if (input.platformRole && !PLATFORM_ROLES.includes(input.platformRole)) throw invalid("unknown platform role");
    if (this.one("SELECT 1 FROM users WHERE email = ?", email)) throw conflict("email_taken", "a user with this email already exists");
    const id = newId("usr");
    this.run("INSERT INTO users (id, email, name, password_hash, platform_role, created_at) VALUES (?, ?, ?, ?, ?, ?)", id, email, name, hashPassword(input.password), input.platformRole ?? null, this.iso());
    return this.userById(id)!;
  }

  /** Signs in. The error never says whether the email exists. Returns the session token (set as a cookie). */
  login(email: string, password: string, kind: "portal" | "extension" = "portal"): { token: string; user: User } {
    const r = this.one("SELECT * FROM users WHERE email = ?", email.trim().toLowerCase());
    const ok = r ? verifyPassword(password, r.password_hash) : (verifyPassword(password, DUMMY_HASH), false);
    if (!r || !ok || r.status !== "active") {
      this.audit({ kind: "system", label: `sign-in attempt for ${email.trim().slice(0, 254)}` }, { action: "auth.login", resourceType: "user", resourceId: r?.id ?? null, outcome: "denied", reason: !r || !ok ? "wrong email or password" : "account disabled" });
      throw new PortalError(401, "invalid_credentials", "wrong email or password");
    }
    // Extension sessions are bearer tokens kept in the extension's private storage: longer-lived, separately revocable.
    const { token, hash } = newToken(kind === "extension" ? "sne_" : "sns_");
    const at = this.iso();
    const maxDays = kind === "extension" ? this.opts.extensionSessionDays : this.opts.sessionMaxDays;
    this.run("INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, expires_at, kind) VALUES (?, ?, ?, ?, ?, ?)", hash, r.id, at, at, this.iso(maxDays * 86_400_000), kind);
    this.run("UPDATE users SET last_login_at = ? WHERE id = ?", at, r.id);
    const user = this.toUser(r);
    this.audit({ kind: "user", user }, { action: "auth.login", resourceType: "user", resourceId: user.id, details: { client: kind } });
    return { token, user };
  }

  /** The signed-in user for a session token of the given kind, or null (expired by age or idleness, revoked, disabled). */
  sessionUser(token: string | undefined, kind: "portal" | "extension" = "portal"): User | null {
    if (!token) return null;
    const s = this.one("SELECT * FROM sessions WHERE token_hash = ?", sha256(token));
    if (!s || s.revoked_at || s.kind !== kind) return null;
    const now = this.now().getTime();
    const idleMs = kind === "extension" ? this.opts.extensionIdleDays * 86_400_000 : this.opts.sessionIdleHours * 3_600_000;
    if (now > Date.parse(s.expires_at) || now - Date.parse(s.last_seen_at) > idleMs) return null;
    const user = this.userById(s.user_id);
    if (!user || user.status !== "active") return null;
    if (now - Date.parse(s.last_seen_at) > 60_000) this.run("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", this.iso(), s.token_hash);
    return user;
  }

  logout(token: string): void {
    this.run("UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL", this.iso(), sha256(token));
  }

  revokeSessions(userId: string): number {
    return this.run("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", this.iso(), userId);
  }

  /** What the signed-in user can see: platform role and permissions, and each organization with their role there. */
  me(user: User) {
    const orgs = this.all("SELECT o.id, o.name, o.status, m.role FROM memberships m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = ? ORDER BY o.name", user.id);
    return {
      user: { id: user.id, email: user.email, name: user.name },
      platform: user.platformRole ? { role: user.platformRole, permissions: PLATFORM_MATRIX[user.platformRole] } : null,
      organizations: orgs.map((o) => ({ id: o.id, name: o.name, status: o.status, role: o.role as OrgRole, permissions: ORG_MATRIX[o.role as OrgRole] })),
    };
  }

  // ---------------------------------------------------------------- authorization

  roleIn(userId: string, orgId: string): OrgRole | null {
    return (this.one("SELECT role FROM memberships WHERE org_id = ? AND user_id = ?", orgId, userId)?.role as OrgRole | undefined) ?? null;
  }

  /**
   * Requires the user to be a member of the organization with the permission. Non-members get 404 so the existence of
   * other tenants' organizations is not revealed. Writes in a suspended organization are refused.
   */
  requireOrg(user: User, orgId: string, p: Permission, write = false): { org: Row; role: OrgRole; actor: Actor } {
    const role = this.roleIn(user.id, orgId);
    const org = role ? this.one("SELECT * FROM organizations WHERE id = ?", orgId) : undefined;
    if (!role || !org) throw notFound("organization");
    if (!orgCan(role, p)) throw forbidden();
    if (write && org.status !== "active") throw new PortalError(423, "organization_suspended", "this organization is suspended; changes are not allowed");
    return { org, role, actor: { kind: "user", user, role } };
  }

  requirePlatform(user: User, p: Permission): Actor {
    if (!platformCan(user.platformRole, p)) throw forbidden();
    return { kind: "user", user };
  }

  // ---------------------------------------------------------------- organizations

  createOrganization(actor: Actor, input: { name: string; ownerEmail: string; planId: string; trial?: boolean }): { org: Row; invitation: { token: string; expiresAt: string } } {
    const name = input.name.trim();
    if (!name || name.length > 120) throw invalid("organization name must be 1-120 characters");
    const plan = this.one("SELECT * FROM plans WHERE id = ? AND active = 1", input.planId);
    if (!plan) throw invalid("unknown or inactive plan");
    return this.tx(() => {
      const id = newId("org");
      const at = this.iso();
      this.run("INSERT INTO organizations (id, name, created_at, created_by) VALUES (?, ?, ?, ?)", id, name, at, actor.kind === "user" ? actor.user.id : null);
      const trial = input.trial && plan.trial_days > 0;
      const days = trial ? plan.trial_days : 30;
      this.run("INSERT INTO subscriptions (org_id, plan_id, status, period_start, period_end, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)", id, plan.id, trial ? "trialing" : "active", at, this.iso(days * 86_400_000), at, at);
      this.audit(actor, { action: "organization.create", resourceType: "organization", resourceId: id, orgId: id, details: { name, plan: plan.name, trial: !!trial } });
      const invitation = this.createInvitation(actor, id, input.ownerEmail, "owner");
      return { org: this.one("SELECT * FROM organizations WHERE id = ?", id)!, invitation };
    });
  }

  listOrganizations(f: { q?: string; status?: string; limit?: number; offset?: number } = {}): { total: number; items: Row[] } {
    const where: string[] = [];
    const p: unknown[] = [];
    if (f.q) where.push("(o.name LIKE ? OR o.id = ?)"), p.push(`%${f.q}%`, f.q);
    if (f.status) where.push("o.status = ?"), p.push(f.status);
    const w = where.length ? "WHERE " + where.join(" AND ") : "";
    const total = Number(this.one(`SELECT COUNT(*) AS n FROM organizations o ${w}`, ...p)!.n);
    const period = this.period();
    const items = this.all(
      `SELECT o.id, o.name, o.status, o.created_at,
        s.status AS sub_status, s.period_end, s.grace_days, pl.name AS plan_name, pl.assessments_per_month,
        (SELECT COUNT(*) FROM memberships m WHERE m.org_id = o.id) AS members,
        (SELECT COUNT(*) FROM projects pr WHERE pr.org_id = o.id AND pr.archived_at IS NULL) AS projects,
        (SELECT COUNT(*) FROM assessments a WHERE a.org_id = o.id AND a.status != 'blocked') AS assessments,
        (SELECT COUNT(*) FROM usage_reservations r WHERE r.org_id = o.id AND r.period = ? AND r.status IN ('held', 'consumed')) AS used,
        (SELECT MAX(at) FROM audit_events e WHERE e.org_id = o.id) AS last_activity,
        (SELECT u.email FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = o.id AND m.role = 'owner' LIMIT 1) AS owner_email
       FROM organizations o LEFT JOIN subscriptions s ON s.org_id = o.id LEFT JOIN plans pl ON pl.id = s.plan_id
       ${w} ORDER BY o.created_at DESC LIMIT ? OFFSET ?`,
      period, ...p, Math.min(100, f.limit ?? 25), f.offset ?? 0,
    );
    return { total, items: items.map((r) => ({ ...r, subscription_effective: this.effectiveStatus(r.sub_status ? { status: r.sub_status, period_end: r.period_end, grace_days: r.grace_days } : null) })) };
  }

  organization(orgId: string): Row {
    const org = this.one("SELECT * FROM organizations WHERE id = ?", orgId);
    if (!org) throw notFound("organization");
    return org;
  }

  setOrganizationStatus(actor: Actor, orgId: string, status: "active" | "suspended", reason: string): Row {
    if (!reason.trim()) throw invalid("a reason is required");
    const org = this.organization(orgId);
    if (org.status === status) return org;
    this.run("UPDATE organizations SET status = ? WHERE id = ?", status, orgId);
    this.audit(actor, { action: status === "suspended" ? "organization.suspend" : "organization.reactivate", resourceType: "organization", resourceId: orgId, orgId, reason, details: { from: org.status, to: status } });
    return this.organization(orgId);
  }

  // ---------------------------------------------------------------- members and invitations

  listMembers(orgId: string): Row[] {
    return this.all("SELECT u.id, u.email, u.name, u.status, u.last_login_at, m.role, m.created_at FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? ORDER BY m.created_at", orgId);
  }

  listInvitations(orgId: string): Row[] {
    return this.all("SELECT id, email, role, created_at, expires_at, accepted_at, revoked_at FROM invitations WHERE org_id = ? ORDER BY created_at DESC LIMIT 100", orgId).map((r) => ({ ...r, state: r.accepted_at ? "accepted" : r.revoked_at ? "revoked" : Date.parse(r.expires_at) < this.now().getTime() ? "expired" : "pending" }));
  }

  private seatsInUse(orgId: string): number {
    const members = Number(this.one("SELECT COUNT(*) AS n FROM memberships WHERE org_id = ?", orgId)!.n);
    const pending = Number(this.one("SELECT COUNT(*) AS n FROM invitations WHERE org_id = ? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ?", orgId, this.iso())!.n);
    return members + pending;
  }

  /** Creates a single-use, expiring invitation. The token is returned once; only its hash is stored. */
  createInvitation(actor: Actor, orgId: string, emailRaw: string, role: OrgRole): { token: string; expiresAt: string; id: string } {
    const email = emailRaw.trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw invalid("enter a valid email address");
    if (!ORG_ROLES.includes(role)) throw invalid("unknown role");
    if (actor.kind === "user" && actor.role) {
      // Inside an organization you may only invite at a lower rank than your own (owners are invited by the platform).
      if (role === "owner" || ORG_RANK[role] >= ORG_RANK[actor.role as OrgRole]) throw forbidden("you can only invite members at a lower role than your own");
    }
    const ent = this.entitlements(orgId);
    if (this.seatsInUse(orgId) >= ent.plan.maxUsers) throw new PortalError(402, "seat_limit", `the plan allows ${ent.plan.maxUsers} members (including pending invitations)`);
    const existing = this.one("SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND u.email = ?", orgId, email);
    if (existing) throw conflict("already_member", "this person is already a member");
    const { token, hash } = newToken("sni_");
    const id = newId("inv");
    const expiresAt = this.iso(this.opts.inviteDays * 86_400_000);
    this.run("INSERT INTO invitations (id, token_hash, org_id, email, role, invited_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", id, hash, orgId, email, role, actor.kind === "user" ? actor.user.id : null, this.iso(), expiresAt);
    this.audit(actor, { action: "member.invite", resourceType: "invitation", resourceId: id, orgId, details: { email, role } });
    return { token, expiresAt, id };
  }

  revokeInvitation(actor: Actor, orgId: string, invitationId: string): void {
    const n = this.run("UPDATE invitations SET revoked_at = ? WHERE id = ? AND org_id = ? AND accepted_at IS NULL AND revoked_at IS NULL", this.iso(), invitationId, orgId);
    if (!n) throw notFound("pending invitation");
    this.audit(actor, { action: "member.invite_revoke", resourceType: "invitation", resourceId: invitationId, orgId });
  }

  /** What an invitation link is for, without accepting it (for the acceptance page). */
  inspectInvitation(token: string): { orgName: string; email: string; role: string; existingUser: boolean } {
    const inv = this.validInvitation(token);
    const org = this.organization(inv.org_id);
    return { orgName: org.name, email: inv.email, role: inv.role, existingUser: !!this.one("SELECT 1 FROM users WHERE email = ?", inv.email) };
  }

  private validInvitation(token: string): Row {
    const inv = this.one("SELECT * FROM invitations WHERE token_hash = ?", sha256(token));
    if (!inv || inv.revoked_at || inv.accepted_at || Date.parse(inv.expires_at) < this.now().getTime()) throw new PortalError(410, "invitation_invalid", "this invitation link is invalid, already used or expired");
    return inv;
  }

  /** Accepts an invitation: a new person sets a name and password; an existing user proves it with their password. */
  acceptInvitation(token: string, input: { name?: string; password: string }): User {
    return this.tx(() => {
      const inv = this.validInvitation(token);
      const existing = this.one("SELECT * FROM users WHERE email = ?", inv.email);
      let user: User;
      if (existing) {
        if (existing.status !== "active" || !verifyPassword(input.password, existing.password_hash)) throw new PortalError(401, "invalid_credentials", "wrong password for this account");
        user = this.toUser(existing);
      } else {
        user = this.createUser({ email: inv.email, name: input.name ?? "", password: input.password });
      }
      if (this.roleIn(user.id, inv.org_id)) throw conflict("already_member", "you are already a member of this organization");
      this.run("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?)", inv.org_id, user.id, inv.role, this.iso());
      this.run("UPDATE invitations SET accepted_at = ? WHERE id = ?", this.iso(), inv.id);
      this.audit({ kind: "user", user, role: inv.role }, { action: "member.join", resourceType: "membership", resourceId: user.id, orgId: inv.org_id, details: { role: inv.role, invitation: inv.id } });
      return user;
    });
  }

  /** Changes a member's role. You cannot change your own role, act on someone at or above your rank, or grant owner. */
  changeRole(actor: Actor & { kind: "user" }, orgId: string, userId: string, role: OrgRole): void {
    if (!ORG_ROLES.includes(role)) throw invalid("unknown role");
    if (userId === actor.user.id) throw forbidden("you cannot change your own role");
    const mine = actor.role as OrgRole;
    const theirs = this.roleIn(userId, orgId);
    if (!theirs) throw notFound("member");
    if (role === "owner") throw forbidden("ownership is transferred with the transfer-ownership action");
    if (ORG_RANK[theirs] >= ORG_RANK[mine] || ORG_RANK[role] >= ORG_RANK[mine]) throw forbidden("you can only manage members below your own role");
    this.run("UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?", role, orgId, userId);
    this.audit(actor, { action: "member.role_change", resourceType: "membership", resourceId: userId, orgId, details: { from: theirs, to: role } });
  }

  /** Removes a member (or lets a non-owner leave). Owners must transfer ownership first. Audit history is kept. */
  removeMember(actor: Actor & { kind: "user" }, orgId: string, userId: string): void {
    const theirs = this.roleIn(userId, orgId);
    if (!theirs) throw notFound("member");
    if (theirs === "owner") throw forbidden("transfer ownership before removing the owner");
    const self = userId === actor.user.id;
    if (!self && ORG_RANK[theirs] >= ORG_RANK[actor.role as OrgRole]) throw forbidden("you can only remove members below your own role");
    this.run("DELETE FROM memberships WHERE org_id = ? AND user_id = ?", orgId, userId);
    this.audit(actor, { action: self ? "member.leave" : "member.remove", resourceType: "membership", resourceId: userId, orgId, details: { role: theirs } });
  }

  /** The owner hands ownership to another member, who becomes owner; the previous owner becomes admin. */
  transferOwnership(actor: Actor & { kind: "user" }, orgId: string, userId: string): void {
    if (actor.role !== "owner") throw forbidden("only the owner can transfer ownership");
    if (userId === actor.user.id || !this.roleIn(userId, orgId)) throw notFound("member");
    this.tx(() => {
      this.run("UPDATE memberships SET role = 'owner' WHERE org_id = ? AND user_id = ?", orgId, userId);
      this.run("UPDATE memberships SET role = 'admin' WHERE org_id = ? AND user_id = ?", orgId, actor.user.id);
      this.audit(actor, { action: "organization.transfer_ownership", resourceType: "membership", resourceId: userId, orgId, details: { from: actor.user.id, to: userId } });
    });
  }

  // ---------------------------------------------------------------- platform users

  listUsers(f: { q?: string; limit?: number; offset?: number } = {}): { total: number; items: Row[] } {
    const w = f.q ? "WHERE u.email LIKE ? OR u.name LIKE ?" : "";
    const p = f.q ? [`%${f.q}%`, `%${f.q}%`] : [];
    const total = Number(this.one(`SELECT COUNT(*) AS n FROM users u ${w}`, ...p)!.n);
    const items = this.all(`SELECT u.id, u.email, u.name, u.platform_role, u.status, u.created_at, u.last_login_at, (SELECT GROUP_CONCAT(o.name || ' (' || m.role || ')', ', ') FROM memberships m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = u.id) AS memberships FROM users u ${w} ORDER BY u.created_at DESC LIMIT ? OFFSET ?`, ...p, Math.min(100, f.limit ?? 25), f.offset ?? 0);
    return { total, items };
  }

  setUserStatus(actor: Actor & { kind: "user" }, userId: string, status: "active" | "disabled", reason: string): void {
    if (!reason.trim()) throw invalid("a reason is required");
    if (userId === actor.user.id) throw forbidden("you cannot disable your own account");
    const target = this.userById(userId);
    if (!target) throw notFound("user");
    if (target.platformRole === "super_admin" && actor.user.platformRole !== "super_admin") throw forbidden("only a super admin can change a super admin");
    this.run("UPDATE users SET status = ? WHERE id = ?", status, userId);
    if (status === "disabled") this.revokeSessions(userId);
    this.audit(actor, { action: status === "disabled" ? "user.disable" : "user.enable", resourceType: "user", resourceId: userId, reason });
  }

  setPlatformRole(actor: Actor & { kind: "user" }, userId: string, role: PlatformRole | null, reason: string): void {
    if (!reason.trim()) throw invalid("a reason is required");
    if (userId === actor.user.id) throw forbidden("you cannot change your own platform role");
    if (role !== null && !PLATFORM_ROLES.includes(role)) throw invalid("unknown platform role");
    const target = this.userById(userId);
    if (!target) throw notFound("user");
    this.run("UPDATE users SET platform_role = ? WHERE id = ?", role, userId);
    this.revokeSessions(userId);
    this.audit(actor, { action: "user.platform_role", resourceType: "user", resourceId: userId, reason, details: { from: target.platformRole, to: role } });
  }

  // ---------------------------------------------------------------- platform settings (outgoing email)

  /** The SMTP configuration as the API shows it: never the password. */
  mailSettings(): MailSettingsView & { stats: ReturnType<Settings["mailStats"]> } {
    return { ...this.settings.view(), stats: this.settings.mailStats() };
  }

  /** The configuration the mailer uses right now, or undefined when email is off. Not exposed over HTTP. */
  mailConfig(): MailConfig | undefined {
    return this.settings.config();
  }

  /** Where operator notices go and which account emails are switched on. Not exposed over HTTP. */
  mailNotifications(): { operator: string; notices: { welcome: boolean; signin: boolean; operator: boolean } } {
    return this.settings.notifications();
  }

  /** Saves the SMTP settings. The audit entry names the fields that changed and never holds the password. */
  updateMailSettings(actor: Actor, patch: MailPatch) {
    const before = this.settings.view();
    const { view, changed } = this.settings.updateMail(patch, actorRef(actor));
    this.audit(actor, {
      action: "settings.mail_update",
      resourceType: "settings",
      resourceId: "mail",
      details: { changed, from: redactView(before), to: redactView(view) },
    });
    return { ...view, stats: this.settings.mailStats() };
  }

  /** Forgets the saved settings: the environment's configuration (or none) applies again. */
  resetMailSettings(actor: Actor, reason: string) {
    if (this.settings.source() !== "database") throw invalid("there are no saved settings to revert: email is configured by the environment");
    const before = this.settings.view();
    const view = this.settings.resetMail();
    this.audit(actor, { action: "settings.mail_reset", resourceType: "settings", resourceId: "mail", reason, details: { from: redactView(before), to: redactView(view) } });
    return { ...view, stats: this.settings.mailStats() };
  }

  /** The configuration to test with: saved settings overlaid with unsaved form values. Throws when incomplete. */
  mailDraft(patch: MailPatch = {}): MailConfig {
    return this.settings.draft(patch);
  }

  /** Records a delivery attempt (the mailer calls this for every message, including test sends). */
  recordMail(r: MailResult): void {
    this.settings.recordMail(r);
  }

  mailLog(limit = 50) {
    return this.settings.mailLog(limit);
  }

  /** Audits a connection test or a test send; the outcome is whatever the SMTP server said. */
  auditMailTest(actor: Actor, e: { action: "settings.mail_test" | "settings.mail_test_send"; host: string; to?: string; ok: boolean; error?: string; details?: Record<string, unknown> }): void {
    this.audit(actor, {
      action: e.action,
      resourceType: "settings",
      resourceId: "mail",
      outcome: e.ok ? "success" : "failure",
      reason: e.error?.slice(0, 300) ?? null,
      details: { host: e.host, ...(e.to ? { to: e.to } : {}), ...(e.details ?? {}) },
    });
  }

  // ---------------------------------------------------------------- plans, subscriptions, entitlements

  /** A plan as the API shows it. `price` is in the currency's minor unit (paise for INR) per billing interval. */
  planView(r: Row) {
    return {
      id: r.id as string, name: r.name as string, description: r.description as string, price: r.price_monthly_cents as number | null, currency: r.currency as string,
      maxUsers: r.max_users as number, maxProjects: r.max_projects as number, assessmentsPerMonth: r.assessments_per_month as number, maxConcurrent: r.max_concurrent as number, retentionDays: r.retention_days as number,
      modules: JSON.parse(r.modules) as Module[], exportAllowed: !!r.export_allowed, trialDays: r.trial_days as number, version: r.version as number, active: !!r.active,
      quotaMode: r.quota_mode as "monthly" | "term", validityDays: r.validity_days as number, scanQuota: r.scan_quota as number, billingInterval: r.billing_interval as string,
      selfServe: !!r.self_serve, isFree: !!r.is_free, carryOver: !!r.carry_over, sort: r.sort as number,
    };
  }
  private toPlan(r: Row) {
    return this.planView(r);
  }

  listPlans() {
    return this.all("SELECT * FROM plans ORDER BY quota_mode DESC, sort, assessments_per_month").map((r) => ({ ...this.toPlan(r), subscribers: Number(this.one("SELECT COUNT(*) AS n FROM subscriptions WHERE plan_id = ?", r.id)!.n) }));
  }

  /** The plans a customer can see and buy in the extension and the portal (active, self-serve), cheapest first. */
  publicPlans() {
    return this.all("SELECT * FROM plans WHERE active = 1 AND self_serve = 1 ORDER BY sort, price_monthly_cents").map((r) => {
      const p = this.toPlan(r);
      return { id: p.id, name: p.name, description: p.description, price: p.price ?? 0, currency: p.currency, validityDays: p.validityDays, scanQuota: p.scanQuota, billingInterval: p.billingInterval, isFree: p.isFree };
    });
  }

  private validatePlan(next: Plan): void {
    for (const k of ["maxUsers", "maxProjects", "assessmentsPerMonth", "maxConcurrent", "retentionDays", "trialDays", "scanQuota", "sort"] as const) {
      if (!Number.isInteger(next[k]) || next[k] < 0 || next[k] > 10_000_000) throw invalid(`${k} must be a whole number from 0 to 10,000,000`);
    }
    if (next.maxConcurrent < 1) throw invalid("maxConcurrent must be at least 1");
    if (!Number.isInteger(next.validityDays) || next.validityDays < 1 || next.validityDays > 3650) throw invalid("validityDays must be 1-3650");
    if (next.price !== null && (!Number.isInteger(next.price) || next.price < 0 || next.price > 1_000_000_000)) throw invalid("price must be a whole number of the currency's minor unit (paise), or empty");
    if (!/^[A-Z]{3}$/.test(next.currency)) throw invalid("currency must be a 3-letter code");
    if (!next.modules.length || next.modules.some((m) => !MODULES.includes(m))) throw invalid(`modules must be from: ${MODULES.join(", ")}`);
    if (!["monthly", "term"].includes(next.quotaMode)) throw invalid("quotaMode must be monthly or term");
    if (!["one_time", "week", "month", "year", "custom"].includes(next.billingInterval)) throw invalid("billingInterval must be one_time, week, month, year or custom");
    if (next.isFree && next.price) throw invalid("a free plan must have price 0");
    if (next.selfServe && next.quotaMode !== "term") throw invalid("self-serve plans must use the term quota mode");
    if (next.selfServe && !next.isFree && !next.price) throw invalid("a paid self-serve plan needs a price");
    if (!next.name.trim() || next.name.length > 60) throw invalid("name must be 1-60 characters");
  }

  /** Updates a plan; each change bumps its version and is audited. Existing term subscriptions keep what they bought. */
  updatePlan(actor: Actor, planId: string, patch: PlanPatch) {
    const r = this.one("SELECT * FROM plans WHERE id = ?", planId);
    if (!r) throw notFound("plan");
    const before = this.toPlan(r);
    const next = { ...before, ...patch };
    this.validatePlan(next);
    if (next.name !== before.name && this.one("SELECT 1 FROM plans WHERE name = ? AND id != ?", next.name, planId)) throw conflict("plan_exists", "another plan has this name");
    this.run(
      "UPDATE plans SET name = ?, description = ?, price_monthly_cents = ?, currency = ?, max_users = ?, max_projects = ?, assessments_per_month = ?, max_concurrent = ?, retention_days = ?, modules = ?, export_allowed = ?, trial_days = ?, active = ?, quota_mode = ?, validity_days = ?, scan_quota = ?, billing_interval = ?, self_serve = ?, is_free = ?, carry_over = ?, sort = ?, version = version + 1, updated_at = ? WHERE id = ?",
      next.name.trim(), next.description, next.price, next.currency, next.maxUsers, next.maxProjects, next.assessmentsPerMonth, next.maxConcurrent, next.retentionDays, JSON.stringify(next.modules), next.exportAllowed ? 1 : 0, next.trialDays, next.active ? 1 : 0,
      next.quotaMode, next.validityDays, next.scanQuota, next.billingInterval, next.selfServe ? 1 : 0, next.isFree ? 1 : 0, next.carryOver ? 1 : 0, next.sort, this.iso(), planId,
    );
    const after = this.toPlan(this.one("SELECT * FROM plans WHERE id = ?", planId)!);
    this.audit(actor, { action: "plan.update", resourceType: "plan", resourceId: planId, details: { before, after } });
    return after;
  }

  /** Creates a plan (inactive until switched on, so a half-configured plan is never sold). */
  createPlan(actor: Actor, input: PlanPatch & { name: string }) {
    if (this.one("SELECT 1 FROM plans WHERE name = ?", input.name.trim())) throw conflict("plan_exists", "a plan with this name exists");
    const id = newId("plan");
    const at = this.iso();
    this.run("INSERT INTO plans (id, name, max_users, max_projects, assessments_per_month, max_concurrent, retention_days, modules, active, created_at, updated_at) VALUES (?, ?, 1, 1, 0, 1, 90, ?, 0, ?, ?)", id, input.name.trim().slice(0, 60), JSON.stringify([...MODULES]), at, at);
    try {
      const plan = this.updatePlan(actor, id, { active: false, ...input });
      this.audit(actor, { action: "plan.create", resourceType: "plan", resourceId: id, details: { plan } });
      return plan;
    } catch (e) {
      this.run("DELETE FROM plans WHERE id = ?", id);
      throw e;
    }
  }

  /** The subscription status right now: past period end it is in grace for grace_days, then expired. */
  effectiveStatus(s: Row | null | undefined): SubscriptionStatus {
    if (!s) return "none";
    if (s.status === "cancelled") return "cancelled";
    const end = Date.parse(s.period_end);
    const now = this.now().getTime();
    if (now <= end) return s.status as SubscriptionStatus;
    if (now <= end + s.grace_days * 86_400_000) return "grace";
    return "expired";
  }

  subscription(orgId: string) {
    const s = this.one("SELECT s.*, p.name AS plan_name FROM subscriptions s JOIN plans p ON p.id = s.plan_id WHERE s.org_id = ?", orgId);
    if (!s) return null;
    return { orgId, planId: s.plan_id, planName: s.plan_name, status: s.status, effectiveStatus: this.effectiveStatus(s), periodStart: s.period_start, periodEnd: s.period_end, graceDays: s.grace_days, billing: s.billing };
  }

  /** Changes plan, status or period (manual billing). Existing assessments and reports are never touched. */
  setSubscription(actor: Actor, orgId: string, input: { planId?: string; status?: "trialing" | "active" | "past_due" | "cancelled"; periodEnd?: string; graceDays?: number; reason: string }) {
    if (!input.reason?.trim()) throw invalid("a reason is required");
    const cur = this.one("SELECT * FROM subscriptions WHERE org_id = ?", orgId);
    if (!cur) throw notFound("subscription");
    if (input.planId && !this.one("SELECT 1 FROM plans WHERE id = ? AND active = 1", input.planId)) throw invalid("unknown or inactive plan");
    if (input.periodEnd && Number.isNaN(Date.parse(input.periodEnd))) throw invalid("periodEnd must be a date");
    if (input.graceDays !== undefined && (!Number.isInteger(input.graceDays) || input.graceDays < 0 || input.graceDays > 90)) throw invalid("graceDays must be 0-90");
    const next = { plan_id: input.planId ?? cur.plan_id, status: input.status ?? cur.status, period_end: input.periodEnd ? new Date(input.periodEnd).toISOString() : cur.period_end, grace_days: input.graceDays ?? cur.grace_days };
    this.run("UPDATE subscriptions SET plan_id = ?, status = ?, period_end = ?, grace_days = ?, updated_at = ? WHERE org_id = ?", next.plan_id, next.status, next.period_end, next.grace_days, this.iso(), orgId);
    this.audit(actor, { action: "subscription.update", resourceType: "subscription", resourceId: orgId, orgId, reason: input.reason, details: { before: { plan: cur.plan_id, status: cur.status, periodEnd: cur.period_end, graceDays: cur.grace_days }, after: next } });
    return this.subscription(orgId);
  }

  /** A time-limited, audited allowance of extra assessments for this period (and until it expires). */
  addQuotaOverride(actor: Actor, orgId: string, input: { extraAssessments: number; reason: string; expiresAt: string }) {
    if (!Number.isInteger(input.extraAssessments) || input.extraAssessments < 1 || input.extraAssessments > 100_000) throw invalid("extraAssessments must be 1-100,000");
    if (!input.reason?.trim()) throw invalid("a reason is required");
    const exp = Date.parse(input.expiresAt);
    if (Number.isNaN(exp) || exp <= this.now().getTime()) throw invalid("expiresAt must be a future date");
    this.organization(orgId);
    const id = newId("qov");
    this.run("INSERT INTO quota_overrides (id, org_id, extra_assessments, reason, expires_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", id, orgId, input.extraAssessments, input.reason.trim(), new Date(exp).toISOString(), actor.kind === "user" ? actor.user.id : null, this.iso());
    this.audit(actor, { action: "quota.override", resourceType: "quota_override", resourceId: id, orgId, reason: input.reason, details: { extraAssessments: input.extraAssessments, expiresAt: new Date(exp).toISOString() } });
    return { id };
  }

  /** What the organization may do right now, from its plan, subscription, overrides and current usage. */
  entitlements(orgId: string) {
    const org = this.organization(orgId);
    const s = this.one("SELECT * FROM subscriptions WHERE org_id = ?", orgId);
    const live = this.toPlan(this.one("SELECT * FROM plans WHERE id = ?", s?.plan_id ?? "plan_starter")!);
    // A term subscription uses the plan as it was bought (snapshot), so later plan edits do not change it.
    const term = live.quotaMode === "term" && s?.credits_total !== null && s?.credits_total !== undefined;
    const plan: Plan = term && s?.plan_snapshot ? { ...live, ...JSON.parse(s.plan_snapshot) } : live;
    const status = this.effectiveStatus(s);
    const period = this.period();
    const extra = Number(this.one("SELECT COALESCE(SUM(extra_assessments), 0) AS n FROM quota_overrides WHERE org_id = ? AND expires_at > ?", orgId, this.iso())!.n);
    // Term plans: scans since the term started count against its credits. Monthly plans: this calendar month.
    const used = term
      ? Number(this.one("SELECT COUNT(*) AS n FROM usage_reservations WHERE org_id = ? AND term_id = ? AND status IN ('held', 'consumed')", orgId, s!.term_id)!.n)
      : Number(this.one("SELECT COUNT(*) AS n FROM usage_reservations WHERE org_id = ? AND period = ? AND status IN ('held', 'consumed')", orgId, period)!.n);
    const running = Number(this.one("SELECT COUNT(*) AS n FROM usage_reservations WHERE org_id = ? AND status = 'held'", orgId)!.n);
    const base = term ? Number(s!.credits_total) : plan.assessmentsPerMonth;
    const limit = base + extra;
    const reasons: string[] = [];
    if (org.status !== "active") reasons.push("organization_suspended");
    if (!["trialing", "active", "past_due", "grace"].includes(status)) reasons.push("subscription_inactive");
    if (used >= limit) reasons.push("quota_exhausted");
    if (running >= plan.maxConcurrent) reasons.push("concurrency_limit");
    const next = term ? s!.period_end : new Date(Date.UTC(this.now().getUTCFullYear(), this.now().getUTCMonth() + 1, 1)).toISOString();
    return { orgStatus: org.status as string, plan, quotaMode: term ? ("term" as const) : ("monthly" as const), subscriptionStatus: status, period, assessments: { limit, base, extra, used, remaining: Math.max(0, limit - used), running, maxConcurrent: plan.maxConcurrent, resetsAt: next, expiresAt: term ? (s!.period_end as string) : null }, canStart: reasons.length === 0, blockedBy: reasons };
  }

  // ---------------------------------------------------------------- projects and authorized scopes

  listProjects(orgId: string) {
    return this.all("SELECT * FROM projects WHERE org_id = ? AND archived_at IS NULL ORDER BY created_at", orgId).map((p) => ({ id: p.id, name: p.name, description: p.description, environment: p.environment, createdAt: p.created_at, scopes: this.scopes(p.id) }));
  }

  private scopes(projectId: string) {
    return this.all("SELECT id, origin, include_subdomains, reason, created_at FROM project_scopes WHERE project_id = ? AND removed_at IS NULL ORDER BY created_at", projectId).map((s) => ({ id: s.id, origin: s.origin, includeSubdomains: !!s.include_subdomains, reason: s.reason, createdAt: s.created_at }));
  }

  project(orgId: string, projectId: string): Row {
    const p = this.one("SELECT * FROM projects WHERE id = ? AND org_id = ? AND archived_at IS NULL", projectId, orgId);
    if (!p) throw notFound("project");
    return p;
  }

  createProject(actor: Actor, orgId: string, input: { name: string; description?: string; environment: string }) {
    const name = input.name.trim();
    if (!name || name.length > 120) throw invalid("project name must be 1-120 characters");
    if (!["development", "qa", "staging", "production"].includes(input.environment)) throw invalid("environment must be development, qa, staging or production");
    const ent = this.entitlements(orgId);
    const count = Number(this.one("SELECT COUNT(*) AS n FROM projects WHERE org_id = ? AND archived_at IS NULL", orgId)!.n);
    if (count >= ent.plan.maxProjects) throw new PortalError(402, "project_limit", `the plan allows ${ent.plan.maxProjects} projects`);
    const id = newId("prj");
    this.run("INSERT INTO projects (id, org_id, name, description, environment, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", id, orgId, name, (input.description ?? "").trim().slice(0, 500), input.environment, actor.kind === "user" ? actor.user.id : null, this.iso());
    this.audit(actor, { action: "project.create", resourceType: "project", resourceId: id, orgId, details: { name, environment: input.environment } });
    return this.listProjects(orgId).find((p) => p.id === id)!;
  }

  archiveProject(actor: Actor, orgId: string, projectId: string, reason: string) {
    if (!reason.trim()) throw invalid("a reason is required");
    this.project(orgId, projectId);
    this.run("UPDATE projects SET archived_at = ? WHERE id = ?", this.iso(), projectId);
    this.audit(actor, { action: "project.archive", resourceType: "project", resourceId: projectId, orgId, reason });
  }

  /** Authorizes an origin for a project. Exact origins only; subdomains need the explicit flag; a reason is required. */
  addScope(actor: Actor, orgId: string, projectId: string, input: { origin: string; includeSubdomains?: boolean; reason: string }) {
    this.project(orgId, projectId);
    const origin = normalizeOrigin(input.origin);
    if (!origin) throw invalid("enter an origin like https://staging.example.com (no path, wildcard or credentials)");
    if (!input.reason?.trim()) throw invalid("a reason is required");
    if (this.one("SELECT 1 FROM project_scopes WHERE project_id = ? AND origin = ? AND removed_at IS NULL", projectId, origin)) throw conflict("scope_exists", "this origin is already authorized for the project");
    const id = newId("scp");
    this.run("INSERT INTO project_scopes (id, project_id, org_id, origin, include_subdomains, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", id, projectId, orgId, origin, input.includeSubdomains ? 1 : 0, input.reason.trim(), actor.kind === "user" ? actor.user.id : null, this.iso());
    this.audit(actor, { action: "scope.add", resourceType: "scope", resourceId: id, orgId, reason: input.reason, details: { project: projectId, origin, includeSubdomains: !!input.includeSubdomains } });
    return { id, origin, includeSubdomains: !!input.includeSubdomains };
  }

  removeScope(actor: Actor, orgId: string, projectId: string, scopeId: string, reason: string) {
    if (!reason.trim()) throw invalid("a reason is required");
    const n = this.run("UPDATE project_scopes SET removed_at = ?, removed_by = ? WHERE id = ? AND project_id = ? AND org_id = ? AND removed_at IS NULL", this.iso(), actor.kind === "user" ? actor.user.id : null, scopeId, projectId, orgId);
    if (!n) throw notFound("scope");
    this.audit(actor, { action: "scope.remove", resourceType: "scope", resourceId: scopeId, orgId, reason, details: { project: projectId } });
  }

  private scopeRules(projectId: string): ScopeRule[] {
    return this.scopes(projectId).map((s) => ({ origin: s.origin, includeSubdomains: s.includeSubdomains }));
  }

  // ---------------------------------------------------------------- extension installations

  listInstallations(orgId: string) {
    return this.all("SELECT id, label, token_prefix, created_at, last_seen_at, extension_version, revoked_at FROM installations WHERE org_id = ? ORDER BY created_at DESC", orgId);
  }

  /** Registers an installation and returns its token once (the extension stores it; the portal keeps only a hash). */
  createInstallation(actor: Actor, orgId: string, label: string): { id: string; token: string } {
    const l = label.trim();
    if (!l || l.length > 80) throw invalid("label must be 1-80 characters");
    const { token, hash } = newToken("sni_inst_");
    const id = newId("ins");
    this.run("INSERT INTO installations (id, org_id, label, token_hash, token_prefix, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", id, orgId, l, hash, token.slice(0, 13), actor.kind === "user" ? actor.user.id : null, this.iso());
    this.audit(actor, { action: "installation.register", resourceType: "installation", resourceId: id, orgId, details: { label: l } });
    return { id, token };
  }

  revokeInstallation(actor: Actor, orgId: string, installationId: string, reason: string) {
    if (!reason.trim()) throw invalid("a reason is required");
    const n = this.run("UPDATE installations SET revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL", this.iso(), installationId, orgId);
    if (!n) throw notFound("active installation");
    this.audit(actor, { action: "installation.revoke", resourceType: "installation", resourceId: installationId, orgId, reason });
  }

  /** The installation for a bearer token, or null when unknown or revoked. */
  installationByToken(token: string | undefined): Installation | null {
    if (!token) return null;
    const r = this.one("SELECT * FROM installations WHERE token_hash = ?", sha256(token));
    if (!r || r.revoked_at) return null;
    return { id: r.id, orgId: r.org_id, label: r.label, tokenPrefix: r.token_prefix, createdAt: r.created_at, lastSeenAt: r.last_seen_at, extensionVersion: r.extension_version, revokedAt: r.revoked_at };
  }

  /** The policy an installation receives: its organization's entitlements and the projects it may test. */
  extensionPolicy(inst: Installation, extensionVersion?: string) {
    this.run("UPDATE installations SET last_seen_at = ?, extension_version = COALESCE(?, extension_version) WHERE id = ?", this.iso(), extensionVersion?.slice(0, 40) ?? null, inst.id);
    const ent = this.entitlements(inst.orgId);
    return {
      organization: { id: inst.orgId, status: ent.orgStatus },
      subscription: ent.subscriptionStatus,
      modules: ent.plan.modules,
      assessments: ent.assessments,
      canStart: ent.canStart,
      blockedBy: ent.blockedBy,
      projects: this.listProjects(inst.orgId).map((p) => ({ id: p.id, name: p.name, environment: p.environment, scopes: p.scopes.map((s) => ({ origin: s.origin, includeSubdomains: s.includeSubdomains })), maxSafety: p.environment === "production" ? "standard" : "full" })),
    };
  }

  // ---------------------------------------------------------------- assessments (called by the extension)

  /**
   * Starts an assessment for an installation. Checks the organization, subscription, plan modules, project scope and
   * production safety limit, then reserves one assessment of quota atomically. Retrying with the same startKey
   * returns the same assessment. A refused start is recorded as "blocked" (no quota used) and returns 403/402.
   */
  startAssessment(inst: Installation, input: { projectId: string; targetUrl: string; modules: string[]; safety: "safe" | "standard" | "full"; extensionVersion?: string; startKey: string }) {
    if (!/^[A-Za-z0-9_.:-]{8,100}$/.test(input.startKey)) throw invalid("startKey must be 8-100 characters of letters, digits, _ . : -");
    if (!input.modules.length || input.modules.some((m) => !MODULES.includes(m as Module))) throw invalid(`modules must be from: ${MODULES.join(", ")}`);
    let target: string;
    try {
      target = new URL(input.targetUrl).origin;
    } catch {
      throw invalid("targetUrl must be a URL");
    }
    this.expireStaleAssessments(inst.orgId);
    const state: { refusal: PortalError | null } = { refusal: null };
    const result = this.tx(() => {
      const again = this.one("SELECT * FROM assessments WHERE installation_id = ? AND start_key = ?", inst.id, input.startKey);
      if (again) return again;
      const project = this.one("SELECT * FROM projects WHERE id = ? AND org_id = ? AND archived_at IS NULL", input.projectId, inst.orgId);
      if (!project) throw notFound("project");
      const ent = this.entitlements(inst.orgId);
      const id = newId("asm");
      const at = this.iso();
      const block = (status: number, code: string, msg: string) => {
        this.run("INSERT INTO assessments (id, org_id, project_id, installation_id, target_origin, modules, safety, status, block_reason, extension_version, start_key, last_activity_at, created_at, ended_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'blocked', ?, ?, ?, ?, ?, ?)", id, inst.orgId, project.id, inst.id, target, JSON.stringify(input.modules), input.safety, code, input.extensionVersion ?? null, input.startKey, at, at, at);
        this.audit({ kind: "installation", installation: inst }, { action: "assessment.blocked", resourceType: "assessment", resourceId: id, orgId: inst.orgId, outcome: "denied", reason: code, details: { project: project.id, target } });
        state.refusal = new PortalError(status, code, msg);
        return this.one("SELECT * FROM assessments WHERE id = ?", id)!;
      };
      if (ent.orgStatus !== "active") return block(403, "organization_suspended", "this organization is suspended");
      if (ent.blockedBy.includes("subscription_inactive")) return block(402, "subscription_inactive", `the subscription is ${ent.subscriptionStatus}`);
      const notAllowed = input.modules.filter((m) => !ent.plan.modules.includes(m as Module));
      if (notAllowed.length) return block(403, "module_not_in_plan", `the plan does not include: ${notAllowed.join(", ")}`);
      if (!originAuthorized(input.targetUrl, this.scopeRules(project.id))) return block(403, "target_not_authorized", `${target} is not an authorized origin for this project`);
      if (input.safety === "full" && project.environment === "production") return block(403, "safety_not_allowed", "the full safety level is not allowed on a production project");
      if (ent.blockedBy.includes("quota_exhausted")) return block(402, "quota_exhausted", `the monthly assessment quota (${ent.assessments.limit}) is used up; it resets ${ent.assessments.resetsAt.slice(0, 10)}`);
      if (ent.blockedBy.includes("concurrency_limit")) return block(429, "concurrency_limit", `the plan allows ${ent.plan.maxConcurrent} assessment(s) at a time`);
      this.run("INSERT INTO assessments (id, org_id, project_id, installation_id, target_origin, modules, safety, status, extension_version, start_key, last_activity_at, created_at, plan_id) VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)", id, inst.orgId, project.id, inst.id, target, JSON.stringify(input.modules), input.safety, input.extensionVersion ?? null, input.startKey, at, at, ent.plan.id);
      this.run("INSERT INTO usage_reservations (assessment_id, org_id, period, status, created_at, updated_at, term_id) VALUES (?, ?, ?, 'held', ?, ?, (SELECT term_id FROM subscriptions WHERE org_id = ?))", id, inst.orgId, this.period(), at, at, inst.orgId);
      this.recordUsage({ orgId: inst.orgId, projectId: project.id, assessmentId: id, installationId: inst.id, type: "assessment.started", quantity: 1, unit: "assessment", billable: false, key: `start:${id}` });
      this.audit({ kind: "installation", installation: inst }, { action: "assessment.start", resourceType: "assessment", resourceId: id, orgId: inst.orgId, details: { project: project.id, target, modules: input.modules, safety: input.safety } });
      return this.one("SELECT * FROM assessments WHERE id = ?", id)!;
    });
    if (state.refusal) throw state.refusal;
    if (result.status === "blocked") throw new PortalError(403, result.block_reason ?? "blocked", "this start was refused earlier");
    return this.assessmentView(result);
  }

  /**
   * Records progress from the extension. Page events are re-checked against the project's current scope, organization
   * status and installation; the reply tells the extension whether it may continue. Duplicate keys are ignored.
   */
  recordEvent(inst: Installation, assessmentId: string, input: { idempotencyKey: string; type: "progress" | "page" | "finding" | "log"; data: Record<string, unknown> }) {
    const a = this.one("SELECT * FROM assessments WHERE id = ? AND org_id = ? AND installation_id = ?", assessmentId, inst.orgId, inst.id);
    if (!a) throw notFound("assessment");
    if (a.status !== "running") throw conflict("not_running", `the assessment is ${a.status}`);
    const org = this.organization(inst.orgId);
    let allowed = true;
    let reason: string | undefined;
    if (org.status !== "active") (allowed = false), (reason = "organization_suspended");
    if (input.type === "page") {
      const url = String(input.data.url ?? "");
      if (!originAuthorized(url, this.scopeRules(a.project_id))) (allowed = false), (reason = "target_not_authorized");
    }
    const data = JSON.stringify(input.data).slice(0, 4000);
    const inserted = this.run("INSERT OR IGNORE INTO assessment_events (id, assessment_id, org_id, type, data, idempotency_key, at) VALUES (?, ?, ?, ?, ?, ?, ?)", newId("evt"), a.id, a.org_id, allowed ? input.type : "scope_violation", data, input.idempotencyKey, this.iso());
    if (inserted && input.type === "progress") {
      const pages = Math.max(a.pages, Math.min(1_000_000, Number(input.data.pages) || 0));
      const actions = Math.max(a.actions, Math.min(10_000_000, Number(input.data.actions) || 0));
      this.run("UPDATE assessments SET pages = ?, actions = ?, last_activity_at = ? WHERE id = ?", pages, actions, this.iso(), a.id);
    } else if (inserted) this.run("UPDATE assessments SET last_activity_at = ? WHERE id = ?", this.iso(), a.id);
    return { accepted: inserted > 0, continue: allowed, reason };
  }

  /**
   * Ends an assessment. Metering policy: an assessment that inspected at least one page counts as one billable
   * assessment, whatever its outcome; one that failed or stopped before any page releases its reservation.
   */
  finishAssessment(inst: Installation | null, assessmentId: string, input: { status: "completed" | "failed" | "cancelled" | "interrupted"; pages?: number; actions?: number; findings?: Partial<Record<"critical" | "major" | "minor" | "info", number>>; error?: string }, actorOverride?: Actor) {
    return this.tx(() => {
      const a = inst ? this.one("SELECT * FROM assessments WHERE id = ? AND org_id = ? AND installation_id = ?", assessmentId, inst.orgId, inst.id) : this.one("SELECT * FROM assessments WHERE id = ?", assessmentId);
      if (!a) throw notFound("assessment");
      if (a.status === input.status) return this.assessmentView(a); // retried completion
      if (!TRANSITIONS[a.status as AssessmentStatus].includes(input.status)) throw conflict("invalid_transition", `cannot change an assessment from ${a.status} to ${input.status}`);
      const n = (v: unknown, max: number) => Math.max(0, Math.min(max, Math.floor(Number(v) || 0)));
      const pages = Math.max(a.pages, n(input.pages, 1_000_000));
      const f = input.findings ?? {};
      this.run(
        "UPDATE assessments SET status = ?, pages = ?, actions = ?, findings_critical = ?, findings_major = ?, findings_minor = ?, findings_info = ?, error = ?, ended_at = ?, last_activity_at = ? WHERE id = ?",
        input.status, pages, Math.max(a.actions, n(input.actions, 10_000_000)), n(f.critical, 100_000), n(f.major, 100_000), n(f.minor, 100_000), n(f.info, 100_000), input.error?.slice(0, 500) ?? null, this.iso(), this.iso(), a.id,
      );
      const billable = pages > 0;
      this.run("UPDATE usage_reservations SET status = ?, updated_at = ? WHERE assessment_id = ? AND status = 'held'", billable ? "consumed" : "released", this.iso(), a.id);
      const base = { orgId: a.org_id, projectId: a.project_id, assessmentId: a.id, installationId: a.installation_id };
      this.recordUsage({ ...base, type: billable ? "assessment.billed" : "assessment.not_billed", quantity: 1, unit: "assessment", billable, key: `end:${a.id}` });
      if (pages) this.recordUsage({ ...base, type: "pages.inspected", quantity: pages, unit: "page", billable: false, key: `pages:${a.id}` });
      const actor = actorOverride ?? (inst ? { kind: "installation" as const, installation: inst } : { kind: "system" as const, label: "system" });
      this.audit(actor, { action: `assessment.${input.status}`, resourceType: "assessment", resourceId: a.id, orgId: a.org_id, details: { pages, billable } });
      return this.assessmentView(this.one("SELECT * FROM assessments WHERE id = ?", a.id)!);
    });
  }

  /** Assessments with no activity for staleAssessmentMinutes are marked interrupted (and metered by the policy). */
  expireStaleAssessments(orgId?: string): number {
    const cutoff = this.iso(-this.opts.staleAssessmentMinutes * 60_000);
    const stale = this.all(`SELECT id FROM assessments WHERE status = 'running' AND last_activity_at < ? ${orgId ? "AND org_id = ?" : ""}`, ...(orgId ? [cutoff, orgId] : [cutoff]));
    for (const s of stale) this.finishAssessment(null, s.id, { status: "interrupted", error: "no activity from the extension" }, { kind: "system", label: "stale-assessment sweeper" });
    return stale.length;
  }

  private assessmentView(a: Row) {
    return {
      id: a.id, orgId: a.org_id, projectId: a.project_id, installationId: a.installation_id, targetOrigin: a.target_origin, modules: JSON.parse(a.modules) as string[], safety: a.safety, status: a.status as AssessmentStatus, blockReason: a.block_reason ?? null,
      extensionVersion: a.extension_version, pages: a.pages, actions: a.actions, findings: { critical: a.findings_critical, major: a.findings_major, minor: a.findings_minor, info: a.findings_info }, error: a.error ?? null,
      createdAt: a.created_at, endedAt: a.ended_at ?? null, durationSeconds: a.ended_at ? Math.round((Date.parse(a.ended_at) - Date.parse(a.created_at)) / 1000) : null,
    };
  }

  listAssessments(f: { orgId?: string; projectId?: string; status?: string; limit?: number; offset?: number }) {
    const where: string[] = [];
    const p: unknown[] = [];
    if (f.orgId) where.push("a.org_id = ?"), p.push(f.orgId);
    if (f.projectId) where.push("a.project_id = ?"), p.push(f.projectId);
    if (f.status) where.push("a.status = ?"), p.push(f.status);
    const w = where.length ? "WHERE " + where.join(" AND ") : "";
    const total = Number(this.one(`SELECT COUNT(*) AS n FROM assessments a ${w}`, ...p)!.n);
    const rows = this.all(`SELECT a.*, pr.name AS project_name, o.name AS org_name, i.label AS installation_label FROM assessments a JOIN projects pr ON pr.id = a.project_id JOIN organizations o ON o.id = a.org_id LEFT JOIN installations i ON i.id = a.installation_id ${w} ORDER BY a.created_at DESC LIMIT ? OFFSET ?`, ...p, Math.min(100, f.limit ?? 25), f.offset ?? 0);
    return { total, items: rows.map((r) => ({ ...this.assessmentView(r), projectName: r.project_name, orgName: r.org_name, installationLabel: r.installation_label })) };
  }

  /** Lets an authorized portal user end an assessment that the extension can no longer report on. */
  cancelAssessment(actor: Actor, orgId: string, assessmentId: string, reason: string) {
    if (!reason.trim()) throw invalid("a reason is required");
    const a = this.one("SELECT * FROM assessments WHERE id = ? AND org_id = ?", assessmentId, orgId);
    if (!a) throw notFound("assessment");
    return this.finishAssessment(null, assessmentId, { status: "cancelled", error: `cancelled in the portal: ${reason.trim().slice(0, 200)}` }, actor);
  }

  // ---------------------------------------------------------------- usage ledger

  /** Appends a usage event once per idempotency key; returns false for a duplicate. */
  recordUsage(e: { orgId: string; projectId?: string | null; assessmentId?: string | null; installationId?: string | null; type: string; quantity: number; unit: string; billable: boolean; key: string; adjustmentOf?: string; reason?: string }): boolean {
    return this.run("INSERT OR IGNORE INTO usage_events (id, org_id, project_id, assessment_id, installation_id, type, quantity, unit, billable, period, idempotency_key, adjustment_of, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", newId("use"), e.orgId, e.projectId ?? null, e.assessmentId ?? null, e.installationId ?? null, e.type, e.quantity, e.unit, e.billable ? 1 : 0, this.period(), e.key, e.adjustmentOf ?? null, e.reason ?? null, this.iso()) > 0;
  }

  usage(orgId: string, period = this.period()) {
    const ent = this.entitlements(orgId);
    const byType = this.all("SELECT type, unit, SUM(quantity) AS quantity, SUM(CASE WHEN billable = 1 THEN quantity ELSE 0 END) AS billable FROM usage_events WHERE org_id = ? AND period = ? GROUP BY type, unit ORDER BY type", orgId, period);
    const byProject = this.all("SELECT p.name AS project, COUNT(*) AS assessments FROM usage_reservations r JOIN assessments a ON a.id = r.assessment_id JOIN projects p ON p.id = a.project_id WHERE r.org_id = ? AND r.period = ? AND r.status IN ('held', 'consumed') GROUP BY p.id ORDER BY assessments DESC", orgId, period);
    const daily = this.all("SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS assessments FROM usage_reservations WHERE org_id = ? AND period = ? AND status IN ('held', 'consumed') GROUP BY day ORDER BY day", orgId, period);
    const periods = this.all("SELECT period, COUNT(*) AS assessments FROM usage_reservations WHERE org_id = ? AND status IN ('held', 'consumed') GROUP BY period ORDER BY period DESC LIMIT 12", orgId);
    const recent = this.all("SELECT id, type, quantity, unit, billable, assessment_id, idempotency_key, at FROM usage_events WHERE org_id = ? ORDER BY at DESC LIMIT 50", orgId);
    const pct = ent.assessments.limit ? Math.round((ent.assessments.used / ent.assessments.limit) * 100) : 100;
    return { period, entitlements: ent, percentUsed: pct, warning: pct >= 100 ? "exhausted" : pct >= 85 ? "85" : pct >= 70 ? "70" : null, byType, byProject, daily, periods, recent };
  }

  // ---------------------------------------------------------------- self-serve accounts (sign-up from the extension)

  /**
   * Self-service sign-up: the user, a personal workspace on the Free plan and a default project, created together or
   * not at all. Emails are normalized and unique, so an address can only ever get one account (and one free scan).
   */
  register(input: { name: string; email: string; password: string; company?: string; source: "extension" | "portal" }): User {
    const free = this.one("SELECT * FROM plans WHERE is_free = 1 AND active = 1 AND quota_mode = 'term' ORDER BY sort LIMIT 1");
    if (!free) throw new PortalError(503, "signup_unavailable", "sign-up is not available right now");
    return this.tx(() => {
      const user = this.createUser({ email: input.email, name: input.name, password: input.password });
      const company = input.company?.trim().slice(0, 120) || null;
      this.run("UPDATE users SET signup_source = ?, company = ? WHERE id = ?", input.source, company, user.id);
      const orgId = newId("org");
      const at = this.iso();
      this.run("INSERT INTO organizations (id, name, created_at, created_by, personal_owner_id) VALUES (?, ?, ?, ?, ?)", orgId, (company ?? `${user.name}'s workspace`).slice(0, 120), at, user.id, user.id);
      this.run("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)", orgId, user.id, at);
      const snap = this.toPlan(free);
      this.run("INSERT INTO subscriptions (org_id, plan_id, status, period_start, period_end, grace_days, billing, credits_total, plan_snapshot, created_at, updated_at, term_id) VALUES (?, ?, 'active', ?, ?, 0, 'free', ?, ?, ?, ?, ?)", orgId, free.id, at, this.iso(snap.validityDays * DAY), snap.scanQuota, JSON.stringify(snap), at, at, newId("term"));
      this.run("INSERT INTO projects (id, org_id, name, description, environment, created_by, created_at) VALUES (?, ?, 'My scans', 'Sites scanned from the SpiderNetra extension.', 'qa', ?, ?)", newId("prj"), orgId, user.id, at);
      this.audit({ kind: "user", user, role: "owner" }, { action: "account.register", resourceType: "user", resourceId: user.id, orgId, details: { source: input.source, plan: snap.name, scans: snap.scanQuota } });
      return user;
    });
  }

  private workspaces(userId: string): Row[] {
    // The personal workspace first, then the others in the order joined.
    return this.all("SELECT m.org_id, m.role, o.name, o.status, o.personal_owner_id FROM memberships m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = ? ORDER BY (o.personal_owner_id = m.user_id) DESC, m.created_at", userId);
  }

  /** The workspace a user scans in: the one asked for (if a member), else their personal workspace, else the first. */
  scanWorkspace(user: User, orgId?: string): { orgId: string; role: OrgRole; personal: boolean } {
    const rows = this.workspaces(user.id);
    const pick = orgId ? rows.find((r) => r.org_id === orgId) : rows[0];
    if (!pick) throw notFound("workspace");
    return { orgId: pick.org_id, role: pick.role as OrgRole, personal: pick.personal_owner_id === user.id };
  }

  /** The per-user installation that attributes a user's extension scans (it has no usable token of its own). */
  private userInstallation(user: User, orgId: string): Installation {
    let r = this.one("SELECT * FROM installations WHERE org_id = ? AND user_id = ?", orgId, user.id);
    if (!r) {
      const id = newId("ins");
      this.run("INSERT INTO installations (id, org_id, label, token_hash, token_prefix, created_by, created_at, user_id) VALUES (?, ?, ?, ?, 'signed-in user', ?, ?, ?)", id, orgId, `Extension (${user.email})`.slice(0, 80), newToken("unused_").hash, user.id, this.iso(), user.id);
      r = this.one("SELECT * FROM installations WHERE id = ?", id)!;
    }
    if (r.revoked_at) throw new PortalError(403, "installation_revoked", "extension access for this account was revoked by an admin");
    return { id: r.id, orgId: r.org_id, label: r.label, tokenPrefix: r.token_prefix, createdAt: r.created_at, lastSeenAt: r.last_seen_at, extensionVersion: r.extension_version, revokedAt: r.revoked_at };
  }

  /** Everything the extension shows about the signed-in account. */
  account(user: User, orgId?: string) {
    const rows = this.workspaces(user.id);
    const base = { user: { id: user.id, name: user.name, email: user.email }, workspaces: rows.map((r) => ({ id: r.org_id, name: r.name, role: r.role, personal: r.personal_owner_id === user.id, status: r.status })) };
    if (!rows.length) return { ...base, workspace: null, plan: null, subscription: null, scans: null, canScan: false, blockedBy: ["no_workspace"], canPurchase: false, recentScans: [] };
    const ws = this.scanWorkspace(user, orgId);
    const org = this.organization(ws.orgId);
    const ent = this.entitlements(ws.orgId);
    const sub = this.subscription(ws.orgId);
    const mayScan = orgCan(ws.role, "assessments.execute");
    const blockedBy = [...ent.blockedBy, ...(mayScan ? [] : ["not_permitted"])];
    const p = ent.plan;
    return {
      ...base,
      workspace: { id: org.id, name: org.name, role: ws.role, personal: ws.personal, status: org.status },
      plan: { id: p.id, name: p.name, isFree: p.isFree, price: p.price ?? 0, currency: p.currency, validityDays: p.validityDays, scanQuota: p.scanQuota, quotaMode: ent.quotaMode },
      subscription: sub ? { status: sub.effectiveStatus, periodStart: sub.periodStart, periodEnd: sub.periodEnd, billing: sub.billing } : null,
      scans: { total: ent.assessments.limit, used: ent.assessments.used, remaining: ent.assessments.remaining, running: ent.assessments.running, renewsOrExpiresAt: ent.assessments.resetsAt },
      canScan: blockedBy.length === 0,
      blockedBy,
      canPurchase: !!this.payments && orgCan(ws.role, "organizations.update"),
      recentScans: this.listAssessments({ orgId: ws.orgId, limit: 5 }).items.map((a) => ({ id: a.id, target: a.targetOrigin, status: a.status, createdAt: a.createdAt, pages: a.pages, findings: a.findings })),
    };
  }

  /**
   * Starts a scan for a signed-in user. One scan = one target URL, whatever the extension discovers inside it.
   * Restricted (internal) hosts are refused. Origins not yet authorized for the workspace are added only when the
   * user confirms they may test them, and only in their personal workspace or with the scopes.manage permission.
   * Quota is then reserved atomically by startAssessment (idempotent per startKey; refusals use no credit).
   */
  startUserScan(user: User, input: { orgId?: string; targetUrl: string; scopeOrigins?: string[]; modules: string[]; safety: "safe" | "standard" | "full"; startKey: string; extensionVersion?: string; authorizationConfirmed?: boolean }) {
    const ws = this.scanWorkspace(user, input.orgId);
    if (!orgCan(ws.role, "assessments.execute")) throw forbidden("your role in this workspace cannot run scans");
    const inst = this.userInstallation(user, ws.orgId);
    const again = this.one("SELECT * FROM assessments WHERE installation_id = ? AND start_key = ?", inst.id, input.startKey);
    if (again && again.status !== "blocked") return this.assessmentView(again);
    const origins: string[] = [];
    for (const raw of [input.targetUrl, ...(input.scopeOrigins ?? [])].slice(0, 10)) {
      let o: string | null = null;
      try {
        o = normalizeOrigin(new URL(raw).origin);
      } catch {
        /* invalid */
      }
      if (!o) throw invalid(`not a valid http(s) URL: ${String(raw).slice(0, 100)}`);
      if (!this.opts.allowPrivateTargets && isRestrictedHost(new URL(o).hostname)) throw new PortalError(400, "target_restricted", `${o} is an internal or private address and cannot be scanned`);
      if (!origins.includes(o)) origins.push(o);
    }
    const ent = this.entitlements(ws.orgId);
    // Refuse early, without side effects, when no new scan is allowed anyway.
    if (!ent.canStart) {
      const why = ent.blockedBy[0]!;
      const status = why === "organization_suspended" ? 403 : why === "concurrency_limit" ? 429 : 402;
      throw new PortalError(status, why, why === "quota_exhausted" ? "you have used all your scans; choose a plan to continue" : why === "subscription_inactive" ? "your plan has expired; renew to continue scanning" : why === "concurrency_limit" ? "another scan is still running" : "this workspace is suspended");
    }
    let project = this.one("SELECT * FROM projects WHERE org_id = ? AND archived_at IS NULL ORDER BY created_at LIMIT 1", ws.orgId);
    const canAuthorize = ws.personal || orgCan(ws.role, "scopes.manage");
    if (!project) {
      if (!canAuthorize) throw new PortalError(403, "no_project", "ask a workspace admin to create a project and authorize the site");
      this.run("INSERT INTO projects (id, org_id, name, description, environment, created_by, created_at) VALUES (?, ?, 'Extension scans', '', 'qa', ?, ?)", newId("prj"), ws.orgId, user.id, this.iso());
      project = this.one("SELECT * FROM projects WHERE org_id = ? AND archived_at IS NULL ORDER BY created_at LIMIT 1", ws.orgId)!;
    }
    const rules = this.scopeRules(project.id);
    const missing = origins.filter((o) => !originAuthorized(o, rules));
    if (missing.length) {
      if (!canAuthorize) throw new PortalError(403, "target_not_authorized", `${missing.join(", ")} is not authorized for this workspace; ask a workspace admin`);
      if (!input.authorizationConfirmed) throw new PortalError(403, "authorization_required", "confirm that you own or are authorized to test this site");
      const actor: Actor = { kind: "user", user, role: ws.role };
      for (const o of missing) this.addScope(actor, ws.orgId, project.id, { origin: o, reason: `Authorization confirmed by ${user.email} when starting a scan from the extension` });
    }
    return this.startAssessment(inst, { projectId: project.id, targetUrl: origins[0]!, modules: input.modules, safety: input.safety, startKey: input.startKey, extensionVersion: input.extensionVersion });
  }

  /** The user's own scan, for progress and completion reports (other members' scans are not reachable). */
  userScanInstallation(user: User, assessmentId: string): Installation {
    const a = this.one("SELECT org_id FROM assessments WHERE id = ?", assessmentId);
    if (!a || !this.roleIn(user.id, a.org_id)) throw notFound("scan");
    return this.userInstallation(user, a.org_id);
  }

  // ---------------------------------------------------------------- term plans, purchases and payments

  /**
   * Activates a term plan for a workspace. Renewal policy (when the plan's carryOver is on): unused credits of a
   * current term carry over and a paid term's new validity starts when the current one ends; credits and time from an
   * expired term are not carried, and free-plan time is never added to a paid plan.
   */
  private activateTermPlan(actor: Actor, orgId: string, snap: Plan, billing: string, ref: string, carryOver = snap.carryOver) {
    const cur = this.one("SELECT * FROM subscriptions WHERE org_id = ?", orgId);
    const now = this.now().getTime();
    let carried = 0;
    let from = now;
    const curSnap = cur?.plan_snapshot ? (JSON.parse(cur.plan_snapshot) as Plan) : null;
    const curStatus = this.effectiveStatus(cur);
    if (cur && cur.credits_total !== null && carryOver && !["expired", "cancelled"].includes(curStatus)) {
      const used = Number(this.one("SELECT COUNT(*) AS n FROM usage_reservations WHERE org_id = ? AND term_id = ? AND status IN ('held', 'consumed')", orgId, cur.term_id)!.n);
      carried = Math.max(0, Number(cur.credits_total) - used);
      if (!curSnap?.isFree) from = Math.max(now, Date.parse(cur.period_end));
    }
    const at = this.iso();
    const end = new Date(from + snap.validityDays * DAY).toISOString();
    const total = snap.scanQuota + carried;
    const termId = newId("term");
    if (cur) this.run("UPDATE subscriptions SET plan_id = ?, status = 'active', period_start = ?, period_end = ?, grace_days = 0, billing = ?, credits_total = ?, plan_snapshot = ?, term_id = ?, updated_at = ? WHERE org_id = ?", snap.id, at, end, billing, total, JSON.stringify(snap), termId, at, orgId);
    else this.run("INSERT INTO subscriptions (org_id, plan_id, status, period_start, period_end, grace_days, billing, credits_total, plan_snapshot, term_id, created_at, updated_at) VALUES (?, ?, 'active', ?, ?, 0, ?, ?, ?, ?, ?, ?)", orgId, snap.id, at, end, billing, total, JSON.stringify(snap), termId, at, at);
    this.audit(actor, { action: "subscription.activate", resourceType: "subscription", resourceId: orgId, orgId, details: { plan: snap.name, planVersion: snap.version, scans: snap.scanQuota, carriedOver: carried, total, periodEnd: end, billing, ref, previous: cur ? { plan: cur.plan_id, periodEnd: cur.period_end, credits: cur.credits_total } : null } });
  }

  /** Whether moving between plans is an upgrade, a downgrade (by price, then scans), the same plan, or a switch of plan type. */
  planDirection(from: Plan | null, to: Plan): "upgrade" | "downgrade" | "same" | "switch" {
    if (!from) return "upgrade";
    if (from.id === to.id) return "same";
    // A scan plan and an organization (monthly) plan measure different things: that is a switch, not up or down.
    if (from.quotaMode !== to.quotaMode) return "switch";
    const rank = (p: Plan) => [p.price ?? 0, p.quotaMode === "term" ? p.scanQuota : p.assessmentsPerMonth];
    const [a, b] = [rank(from), rank(to)];
    return b[0]! > a[0]! || (b[0] === a[0] && b[1]! > a[1]!) ? "upgrade" : b[0]! < a[0]! || b[1]! < a[1]! ? "downgrade" : "same";
  }

  /**
   * An admin moves a workspace to another plan (upgrade or downgrade) without payment, effective now. For scan plans,
   * `carryOver` decides whether the unused scans (and remaining paid time) are kept; by default the plan's own rule.
   * Audited with the direction and before/after values.
   */
  assignPlan(actor: Actor, orgId: string, planId: string, reason: string, opts: { carryOver?: boolean } = {}) {
    if (!reason?.trim()) throw invalid("a reason is required");
    const r = this.one("SELECT * FROM plans WHERE id = ?", planId);
    if (!r) throw notFound("plan");
    this.organization(orgId);
    const plan = this.toPlan(r);
    const before = this.entitlements(orgId);
    const direction = this.planDirection(before.plan, plan);
    this.tx(() => {
      if (plan.quotaMode === "term") this.activateTermPlan(actor, orgId, plan, "manual", `admin ${direction}: ${reason.trim().slice(0, 200)}`, opts.carryOver ?? plan.carryOver);
      else this.run("UPDATE subscriptions SET plan_id = ?, status = 'active', credits_total = NULL, plan_snapshot = NULL, term_id = NULL, period_start = ?, period_end = ?, grace_days = 7, billing = 'manual', updated_at = ? WHERE org_id = ?", planId, this.iso(), this.iso(30 * DAY), this.iso(), orgId);
      this.audit(actor, { action: `subscription.${direction === "same" ? "renew" : direction}`, resourceType: "subscription", resourceId: orgId, orgId, reason, details: { from: { plan: before.plan.name, scans: before.assessments.limit, used: before.assessments.used, until: before.assessments.resetsAt }, to: { plan: plan.name }, carryOver: plan.quotaMode === "term" ? (opts.carryOver ?? plan.carryOver) : null } });
    });
    return { subscription: this.subscription(orgId), entitlements: this.entitlements(orgId), direction };
  }

  /**
   * An admin increases or decreases the current scan plan: adds or removes scans and moves the end date. Scans can't
   * go below those already used, and the plan can't end before it started. Audited with before and after values.
   */
  adjustTerm(actor: Actor, orgId: string, input: { scansDelta?: number; daysDelta?: number; reason: string }) {
    if (!input.reason?.trim()) throw invalid("a reason is required");
    const scans = input.scansDelta ?? 0;
    const days = input.daysDelta ?? 0;
    if (!Number.isInteger(scans) || !Number.isInteger(days) || Math.abs(scans) > 1_000_000 || Math.abs(days) > 3650) throw invalid("changes must be whole numbers (scans up to ±1,000,000, days up to ±3,650)");
    if (!scans && !days) throw invalid("enter a change in scans or days");
    return this.tx(() => {
      const s = this.one("SELECT * FROM subscriptions WHERE org_id = ?", orgId);
      if (!s) throw notFound("subscription");
      if (s.credits_total === null) throw new PortalError(409, "not_a_scan_plan", "this workspace is on an organization plan; use Change subscription or a quota override");
      const used = Number(this.one("SELECT COUNT(*) AS n FROM usage_reservations WHERE org_id = ? AND term_id = ? AND status IN ('held', 'consumed')", orgId, s.term_id)!.n);
      const total = Number(s.credits_total) + scans;
      if (total < used) throw invalid(`scans can't go below the ${used} already used (the most you can remove is ${Number(s.credits_total) - used})`);
      const end = new Date(Date.parse(s.period_end) + days * DAY);
      if (end.getTime() <= Date.parse(s.period_start)) throw invalid("the plan can't end before it started");
      this.run("UPDATE subscriptions SET credits_total = ?, period_end = ?, updated_at = ? WHERE org_id = ?", total, end.toISOString(), this.iso(), orgId);
      this.audit(actor, { action: scans > 0 || (!scans && days > 0) ? "subscription.increase" : "subscription.decrease", resourceType: "subscription", resourceId: orgId, orgId, reason: input.reason, details: { scansDelta: scans, daysDelta: days, before: { scans: Number(s.credits_total), until: s.period_end }, after: { scans: total, until: end.toISOString() }, used } });
      return this.entitlements(orgId);
    });
  }

  /** Creates a payment order for a self-serve plan. The checkout link carries a one-time token (stored hashed). */
  async createCheckout(user: User, input: { planId: string; orgId?: string }) {
    if (!this.payments) throw new PortalError(503, "payments_unavailable", "payments are not configured on this server yet");
    const ws = this.scanWorkspace(user, input.orgId);
    if (!orgCan(ws.role, "organizations.update")) throw forbidden("only the workspace owner or an admin can buy a plan");
    const r = this.one("SELECT * FROM plans WHERE id = ? AND active = 1 AND self_serve = 1 AND is_free = 0 AND quota_mode = 'term'", input.planId);
    if (!r) throw invalid("this plan cannot be bought");
    const plan = this.toPlan(r);
    if (!plan.price) throw invalid("this plan has no price");
    const id = newId("pay");
    const { token, hash } = newToken("snc_");
    const { orderId } = await this.payments.createOrder({ amount: plan.price, currency: plan.currency, receipt: id, notes: { payment: id, workspace: ws.orgId, plan: plan.id } });
    const at = this.iso();
    this.run("INSERT INTO payments (id, org_id, user_id, plan_id, plan_snapshot, provider, provider_order_id, checkout_token_hash, amount, currency, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'created', ?, ?)", id, ws.orgId, user.id, plan.id, JSON.stringify(plan), this.payments.name, orderId, hash, plan.price, plan.currency, at, at);
    this.audit({ kind: "user", user, role: ws.role }, { action: "payment.create", resourceType: "payment", resourceId: id, orgId: ws.orgId, details: { plan: plan.name, amount: plan.price, currency: plan.currency, provider: this.payments.name } });
    return { paymentId: id, checkoutPath: `/portal/checkout.html#${id}.${token}` };
  }

  private paymentForCheckout(paymentId: string, token: string): Row {
    const p = this.one("SELECT * FROM payments WHERE id = ? AND checkout_token_hash = ?", paymentId, sha256(token));
    if (!p) throw notFound("payment");
    return p;
  }

  /** What the checkout page needs. Only with the payment's one-time checkout token. */
  checkoutSession(paymentId: string, token: string) {
    const p = this.paymentForCheckout(paymentId, token);
    const user = this.userById(p.user_id)!;
    const plan = JSON.parse(p.plan_snapshot) as Plan;
    return { paymentId: p.id, status: p.status, provider: p.provider, keyId: this.payments?.publicKey ?? null, orderId: p.provider_order_id, amount: p.amount, currency: p.currency, plan: { name: plan.name, scanQuota: plan.scanQuota, validityDays: plan.validityDays }, email: user.email, name: user.name };
  }

  /** Marks a payment paid and activates its plan, exactly once (a repeat is a no-op). */
  private markPaid(p: Row, providerPaymentId: string, via: string) {
    return this.tx(() => {
      const cur = this.one("SELECT * FROM payments WHERE id = ?", p.id)!;
      if (cur.status === "paid") return this.paymentView(cur);
      if (!["created", "failed"].includes(cur.status)) throw conflict("payment_closed", `the payment is ${cur.status}`);
      const at = this.iso();
      this.run("UPDATE payments SET status = 'paid', provider_payment_id = ?, paid_at = ?, updated_at = ?, failure_reason = NULL WHERE id = ?", providerPaymentId, at, at, cur.id);
      const actor: Actor = { kind: "system", label: `payment ${cur.provider} (${via})` };
      this.audit(actor, { action: "payment.paid", resourceType: "payment", resourceId: cur.id, orgId: cur.org_id, details: { amount: cur.amount, currency: cur.currency, providerPaymentId, via } });
      this.activateTermPlan(actor, cur.org_id, JSON.parse(cur.plan_snapshot) as Plan, cur.provider, cur.id);
      return this.paymentView(this.one("SELECT * FROM payments WHERE id = ?", cur.id)!);
    });
  }

  /** Verifies the provider's signature from the checkout page, then activates the plan. */
  verifyCheckout(paymentId: string, token: string, r: { providerOrderId: string; providerPaymentId: string; signature: string }) {
    const p = this.paymentForCheckout(paymentId, token);
    if (!this.payments || p.provider !== this.payments.name) throw new PortalError(503, "payments_unavailable", "this payment's provider is not configured");
    if (r.providerOrderId !== p.provider_order_id || !this.payments.verifyPayment({ orderId: p.provider_order_id, paymentId: r.providerPaymentId, signature: r.signature })) {
      this.audit({ kind: "system", label: "checkout verification" }, { action: "payment.verify_failed", resourceType: "payment", resourceId: p.id, orgId: p.org_id, outcome: "denied", reason: "signature mismatch" });
      throw new PortalError(400, "payment_unverified", "the payment could not be verified");
    }
    return this.markPaid(p, r.providerPaymentId, "checkout");
  }

  /** The checkout page reports a failure or cancellation (nothing is activated). */
  failCheckout(paymentId: string, token: string, reason: string, cancelled = false) {
    const p = this.paymentForCheckout(paymentId, token);
    if (p.status === "created") {
      this.run("UPDATE payments SET status = ?, failure_reason = ?, updated_at = ? WHERE id = ?", cancelled ? "cancelled" : "failed", reason.slice(0, 300), this.iso(), p.id);
      this.audit({ kind: "system", label: "checkout" }, { action: cancelled ? "payment.cancelled" : "payment.failed", resourceType: "payment", resourceId: p.id, orgId: p.org_id, outcome: "failure", reason: reason.slice(0, 300) });
    }
    return this.paymentView(this.one("SELECT * FROM payments WHERE id = ?", p.id)!);
  }

  /** Development provider only: simulate the provider's result, signed the same way a real one is verified. */
  devCompleteCheckout(paymentId: string, token: string, outcome: "paid" | "failed") {
    const p = this.paymentForCheckout(paymentId, token);
    if (this.payments?.name !== "dev" || p.provider !== "dev") throw forbidden("test payments are only available with the development provider");
    if (outcome === "failed") return this.failCheckout(paymentId, token, "test payment declined");
    const dev = this.payments as DevProvider;
    const providerPaymentId = `dev_pay_${newId("x").slice(2)}`;
    return this.verifyCheckout(paymentId, token, { providerOrderId: p.provider_order_id, providerPaymentId, signature: dev.sign(p.provider_order_id, providerPaymentId) });
  }

  /** A provider webhook, already signature-checked by the HTTP layer. Each event id is processed once. */
  handleWebhook(provider: string, eventId: string, type: string, payload: { orderId?: string; paymentId?: string; reason?: string }) {
    const fresh = this.run("INSERT OR IGNORE INTO webhook_events (provider, event_id, type, received_at, outcome) VALUES (?, ?, ?, ?, 'received')", provider, eventId, type, this.iso());
    if (!fresh) return { duplicate: true };
    const p = payload.orderId ? this.one("SELECT * FROM payments WHERE provider = ? AND provider_order_id = ?", provider, payload.orderId) : payload.paymentId ? this.one("SELECT * FROM payments WHERE provider = ? AND provider_payment_id = ?", provider, payload.paymentId) : undefined;
    if (!p) return { ignored: "unknown payment" };
    const actor: Actor = { kind: "system", label: `${provider} webhook` };
    if ((type === "payment.captured" || type === "order.paid") && payload.paymentId) this.markPaid(p, payload.paymentId, "webhook");
    else if (type === "payment.failed" && p.status === "created") {
      this.run("UPDATE payments SET status = 'failed', failure_reason = ?, updated_at = ? WHERE id = ?", (payload.reason ?? "failed at the provider").slice(0, 300), this.iso(), p.id);
      this.audit(actor, { action: "payment.failed", resourceType: "payment", resourceId: p.id, orgId: p.org_id, outcome: "failure", reason: payload.reason ?? null });
    } else if (type.startsWith("refund.") && p.status === "paid") {
      // Credits are not removed automatically: an admin decides (the refund is visible in the portal and audit log).
      this.run("UPDATE payments SET status = 'refunded', updated_at = ? WHERE id = ?", this.iso(), p.id);
      this.audit(actor, { action: "payment.refunded", resourceType: "payment", resourceId: p.id, orgId: p.org_id, details: { note: "review the workspace's plan manually" } });
    }
    return { processed: true };
  }

  private paymentView(p: Row) {
    const plan = JSON.parse(p.plan_snapshot) as Plan;
    return { id: p.id, orgId: p.org_id, userId: p.user_id, plan: plan.name, planId: p.plan_id, provider: p.provider, providerOrderId: p.provider_order_id, providerPaymentId: p.provider_payment_id, amount: p.amount, currency: p.currency, status: p.status, failureReason: p.failure_reason, createdAt: p.created_at, paidAt: p.paid_at };
  }

  listPayments(f: { orgId?: string; userId?: string; status?: string; limit?: number; offset?: number } = {}) {
    const where: string[] = [];
    const p: unknown[] = [];
    if (f.orgId) where.push("pm.org_id = ?"), p.push(f.orgId);
    if (f.userId) where.push("pm.user_id = ?"), p.push(f.userId);
    if (f.status) where.push("pm.status = ?"), p.push(f.status);
    const w = where.length ? "WHERE " + where.join(" AND ") : "";
    const total = Number(this.one(`SELECT COUNT(*) AS n FROM payments pm ${w}`, ...p)!.n);
    const rows = this.all(`SELECT pm.*, u.email, o.name AS org_name FROM payments pm JOIN users u ON u.id = pm.user_id JOIN organizations o ON o.id = pm.org_id ${w} ORDER BY pm.created_at DESC LIMIT ? OFFSET ?`, ...p, Math.min(100, f.limit ?? 25), f.offset ?? 0);
    return { total, items: rows.map((r) => ({ ...this.paymentView(r), email: r.email, orgName: r.org_name })) };
  }

  // ---------------------------------------------------------------- password resets (no email service: admin links)

  /** An admin creates a one-time, 24-hour password reset link for a user. */
  createPasswordReset(actor: Actor, userId: string) {
    const u = this.userById(userId);
    if (!u) throw notFound("user");
    const { token, hash } = newToken("snr_");
    const id = newId("pwr");
    this.run("INSERT INTO password_resets (id, token_hash, user_id, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)", id, hash, userId, actor.kind === "user" ? actor.user.id : null, this.iso(), this.iso(DAY));
    this.audit(actor, { action: "user.password_reset_link", resourceType: "user", resourceId: userId });
    return { resetPath: `/portal/#/reset/${token}`, expiresAt: this.iso(DAY) };
  }

  /** Sets a new password with a reset token; signs the user out everywhere. */
  completePasswordReset(token: string, password: string) {
    const problem = passwordProblem(password);
    if (problem) throw invalid(problem);
    return this.tx(() => {
      const r = this.one("SELECT * FROM password_resets WHERE token_hash = ?", sha256(token));
      if (!r || r.used_at || Date.parse(r.expires_at) < this.now().getTime()) throw new PortalError(410, "reset_invalid", "this reset link is invalid, already used or expired");
      this.run("UPDATE users SET password_hash = ? WHERE id = ?", hashPassword(password), r.user_id);
      this.run("UPDATE password_resets SET used_at = ? WHERE id = ?", this.iso(), r.id);
      this.revokeSessions(r.user_id);
      const user = this.userById(r.user_id)!;
      this.audit({ kind: "user", user }, { action: "user.password_reset", resourceType: "user", resourceId: user.id });
      return user;
    });
  }

  /** A "forgot password" request: recorded for admins (no email is sent; the answer never says if the email exists). */
  requestPasswordReset(email: string) {
    const u = this.one("SELECT id FROM users WHERE email = ?", email.trim().toLowerCase());
    this.audit({ kind: "system", label: `password reset request for ${email.trim().slice(0, 254)}` }, { action: "user.password_reset_request", resourceType: "user", resourceId: u?.id ?? null, outcome: u ? "success" : "denied" });
  }

  // ---------------------------------------------------------------- platform: users with their plan

  /** Users with the plan of their main workspace (personal, else first), filterable by plan, status, source and usage. */
  listUsersWithPlans(f: { q?: string; planId?: string; subscription?: string; source?: string; nearLimit?: boolean; limit?: number; offset?: number } = {}) {
    const w = f.q ? "WHERE u.email LIKE ? OR u.name LIKE ?" : "";
    const p = f.q ? [`%${f.q}%`, `%${f.q}%`] : [];
    const users = this.all(`SELECT u.*, (SELECT GROUP_CONCAT(o.name || ' (' || m.role || ')', ', ') FROM memberships m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = u.id) AS memberships FROM users u ${w} ORDER BY u.created_at DESC LIMIT 5000`, ...p);
    const rows = users.map((u) => {
      const ws = this.workspaces(u.id)[0];
      const ent = ws ? this.entitlements(ws.org_id) : null;
      return {
        id: u.id, email: u.email, name: u.name, platform_role: u.platform_role, status: u.status, created_at: u.created_at, last_login_at: u.last_login_at, signup_source: u.signup_source, memberships: u.memberships,
        workspaceId: ws?.org_id ?? null, planId: ent?.plan.id ?? null, plan: ent?.plan.name ?? null, isFree: ent?.plan.isFree ?? null, subscription: ent?.subscriptionStatus ?? "none",
        scansUsed: ent?.assessments.used ?? 0, scansLimit: ent?.assessments.limit ?? 0, expiresAt: ent?.assessments.expiresAt ?? null,
      };
    });
    const filtered = rows.filter((r) => (!f.planId || r.planId === f.planId) && (!f.subscription || r.subscription === f.subscription) && (!f.source || r.signup_source === f.source) && (!f.nearLimit || (r.scansLimit > 0 && r.scansUsed / r.scansLimit >= 0.8)));
    const offset = f.offset ?? 0;
    return { total: filtered.length, items: filtered.slice(offset, offset + Math.min(100, f.limit ?? 25)) };
  }

  /** One user's profile, workspaces, plan, scans, payments and audit trail, for platform admins. */
  userDetail(userId: string) {
    const u = this.one("SELECT * FROM users WHERE id = ?", userId);
    if (!u) throw notFound("user");
    const ws = this.workspaces(userId);
    const main = ws[0];
    return {
      user: { id: u.id, email: u.email, name: u.name, platformRole: u.platform_role, status: u.status, createdAt: u.created_at, lastLoginAt: u.last_login_at, signupSource: u.signup_source, company: u.company ?? null },
      workspaces: ws.map((r) => ({ id: r.org_id, name: r.name, role: r.role, personal: r.personal_owner_id === userId, status: r.status })),
      main: main ? { orgId: main.org_id, entitlements: this.entitlements(main.org_id), subscription: this.subscription(main.org_id) } : null,
      scans: main ? this.listAssessments({ orgId: main.org_id, limit: 20 }).items : [],
      payments: this.listPayments({ userId, limit: 50 }).items,
      audit: this.all("SELECT * FROM audit_events WHERE actor_id = ? OR resource_id = ? ORDER BY seq DESC LIMIT 50", userId, userId).map((r) => ({ seq: r.seq, at: r.at, actor: r.actor_label, actorRole: r.actor_role, orgId: r.org_id, action: r.action, resourceType: r.resource_type, resourceId: r.resource_id, outcome: r.outcome, reason: r.reason, details: JSON.parse(r.details) })),
    };
  }

  // ---------------------------------------------------------------- dashboards

  /** The customer workspace overview, from the organization's own records. */
  orgOverview(orgId: string) {
    const org = this.organization(orgId);
    const counts = this.one(
      `SELECT (SELECT COUNT(*) FROM memberships WHERE org_id = ?) AS members,
        (SELECT COUNT(*) FROM projects WHERE org_id = ? AND archived_at IS NULL) AS projects,
        (SELECT COUNT(*) FROM installations WHERE org_id = ? AND revoked_at IS NULL) AS installations,
        (SELECT COUNT(*) FROM assessments WHERE org_id = ? AND status = 'running') AS running,
        (SELECT COALESCE(SUM(findings_critical), 0) FROM assessments WHERE org_id = ?) AS critical,
        (SELECT COALESCE(SUM(findings_major), 0) FROM assessments WHERE org_id = ?) AS major,
        (SELECT COALESCE(SUM(findings_minor), 0) FROM assessments WHERE org_id = ?) AS minor,
        (SELECT COALESCE(SUM(findings_info), 0) FROM assessments WHERE org_id = ?) AS info`,
      orgId, orgId, orgId, orgId, orgId, orgId, orgId, orgId,
    )!;
    return { organization: { id: org.id, name: org.name, status: org.status, createdAt: org.created_at }, subscription: this.subscription(orgId), entitlements: this.entitlements(orgId), counts, recentAssessments: this.listAssessments({ orgId, limit: 5 }).items };
  }

  /** The platform operations overview. Every number is a query over stored records; `definitions` says which. */
  platformOverview(days = 30) {
    this.expireStaleAssessments();
    const since = this.iso(-days * 86_400_000);
    const period = this.period();
    const soon = this.iso(14 * 86_400_000);
    const n = (sql: string, ...p: unknown[]) => Number(this.one(sql, ...p)!.n);
    const subs = this.all("SELECT s.org_id, s.status, s.period_end, s.grace_days, s.credits_total, s.term_id, p.name AS plan, p.is_free FROM subscriptions s JOIN plans p ON p.id = s.plan_id");
    const eff = subs.map((s) => ({ org: s.org_id as string, plan: s.plan, free: !!s.is_free, term: s.credits_total !== null, status: this.effectiveStatus(s), end: s.period_end, credits: s.credits_total as number | null, termId: s.term_id as string | null }));
    const live = (s: (typeof eff)[number]) => ["active", "trialing", "past_due", "grace"].includes(s.status);
    // Term workspaces that used 80% or more of their credits and still have some left.
    const nearLimit = eff
      .filter((s) => s.term && live(s) && (s.credits ?? 0) > 0)
      .map((s) => ({ ...s, used: n("SELECT COUNT(*) AS n FROM usage_reservations WHERE org_id = ? AND term_id = ? AND status IN ('held', 'consumed')", s.org, s.termId) }))
      .filter((s) => s.used / (s.credits ?? 1) >= 0.8 && s.used < (s.credits ?? 0))
      .map((s) => ({ orgId: s.org, name: String(this.one("SELECT name FROM organizations WHERE id = ?", s.org)?.name ?? s.org), plan: s.plan, used: s.used, total: s.credits }));
    const revenue = this.all("SELECT currency, SUM(amount) AS amount, COUNT(*) AS payments FROM payments WHERE status = 'paid' AND paid_at >= ? GROUP BY currency", since);
    const metrics = {
      organizations: n("SELECT COUNT(*) AS n FROM organizations"),
      activeOrganizations: n("SELECT COUNT(*) AS n FROM organizations WHERE status = 'active'"),
      suspendedOrganizations: n("SELECT COUNT(*) AS n FROM organizations WHERE status = 'suspended'"),
      trialOrganizations: eff.filter((s) => s.status === "trialing").length,
      activeSubscriptions: eff.filter((s) => ["active", "trialing", "past_due", "grace"].includes(s.status)).length,
      expiringSubscriptions: eff.filter((s) => ["active", "trialing"].includes(s.status) && s.end <= soon).length,
      users: n("SELECT COUNT(*) AS n FROM users"),
      activeUsers: n("SELECT COUNT(*) AS n FROM users WHERE last_login_at >= ?", since),
      installations: n("SELECT COUNT(*) AS n FROM installations WHERE revoked_at IS NULL"),
      activeInstallations: n("SELECT COUNT(*) AS n FROM installations WHERE revoked_at IS NULL AND last_seen_at >= ?", since),
      runningAssessments: n("SELECT COUNT(*) AS n FROM assessments WHERE status = 'running'"),
      completedAssessments: n("SELECT COUNT(*) AS n FROM assessments WHERE status = 'completed' AND created_at >= ?", since),
      failedAssessments: n("SELECT COUNT(*) AS n FROM assessments WHERE status IN ('failed', 'interrupted') AND created_at >= ?", since),
      blockedStarts: n("SELECT COUNT(*) AS n FROM assessments WHERE status = 'blocked' AND created_at >= ?", since),
      assessmentsThisPeriod: n("SELECT COUNT(*) AS n FROM usage_reservations WHERE period = ? AND status IN ('held', 'consumed')", period),
      monthlyActiveOrganizations: n("SELECT COUNT(DISTINCT org_id) AS n FROM usage_reservations WHERE period = ? AND status IN ('held', 'consumed')", period),
      selfServeSignups: n("SELECT COUNT(*) AS n FROM users WHERE signup_source IN ('extension', 'portal') AND created_at >= ?", since),
      freeWorkspaces: eff.filter((s) => s.free && live(s)).length,
      paidWorkspaces: eff.filter((s) => s.term && !s.free && live(s)).length,
      expiredSubscriptions: eff.filter((s) => s.status === "expired").length,
      successfulPayments: n("SELECT COUNT(*) AS n FROM payments WHERE status = 'paid' AND paid_at >= ?", since),
      failedPayments: n("SELECT COUNT(*) AS n FROM payments WHERE status IN ('failed', 'cancelled') AND updated_at >= ?", since),
      totalScans: n("SELECT COUNT(*) AS n FROM assessments WHERE status != 'blocked' AND created_at >= ?", since),
      workspacesNearLimit: nearLimit.length,
    };
    const definitions: Record<keyof typeof metrics, string> = {
      organizations: "All organizations.",
      activeOrganizations: "Organizations not suspended.",
      suspendedOrganizations: "Organizations suspended by the platform.",
      trialOrganizations: "Subscriptions in their trial period now.",
      activeSubscriptions: "Subscriptions that allow assessments now (trialing, active, past due, or in grace).",
      expiringSubscriptions: "Trialing or active subscriptions whose period ends within 14 days.",
      users: "All user accounts.",
      activeUsers: `Users who signed in during the last ${days} days.`,
      installations: "Registered extension installations not revoked.",
      activeInstallations: `Installations that contacted the portal in the last ${days} days.`,
      runningAssessments: "Assessments currently running (stale ones are marked interrupted first).",
      completedAssessments: `Assessments completed in the last ${days} days.`,
      failedAssessments: `Assessments that failed or were interrupted in the last ${days} days.`,
      blockedStarts: `Assessment starts refused (scope, quota, plan, suspension) in the last ${days} days.`,
      assessmentsThisPeriod: `Assessments counted against quotas in ${period} (running or billed).`,
      monthlyActiveOrganizations: `Organizations that ran at least one assessment in ${period}.`,
      selfServeSignups: `Accounts created by self sign-up (extension or portal) in the last ${days} days.`,
      freeWorkspaces: "Workspaces on a free plan now.",
      paidWorkspaces: "Workspaces on an active paid scan plan (weekly, monthly, yearly…).",
      expiredSubscriptions: "Subscriptions past their end and grace period.",
      successfulPayments: `Payments verified as paid in the last ${days} days.`,
      failedPayments: `Payments that failed or were cancelled in the last ${days} days.`,
      totalScans: `Scans (assessments) that started in the last ${days} days.`,
      workspacesNearLimit: "Workspaces on a scan plan that used 80% or more of their scans and have some left.",
    };
    const byDay = this.all("SELECT substr(created_at, 1, 10) AS day, SUM(status = 'completed') AS completed, SUM(status IN ('failed', 'interrupted', 'cancelled')) AS failed, SUM(status = 'running') AS running FROM assessments WHERE created_at >= ? AND status != 'blocked' GROUP BY day ORDER BY day", since);
    const newOrgs = this.all("SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS n FROM organizations WHERE created_at >= ? GROUP BY day ORDER BY day", since);
    const planMix: Record<string, number> = {};
    for (const s of eff) planMix[s.plan] = (planMix[s.plan] ?? 0) + 1;
    const severity = this.one("SELECT COALESCE(SUM(findings_critical), 0) AS critical, COALESCE(SUM(findings_major), 0) AS major, COALESCE(SUM(findings_minor), 0) AS minor, COALESCE(SUM(findings_info), 0) AS info FROM assessments WHERE created_at >= ?", since)!;
    const versions = this.all("SELECT COALESCE(extension_version, 'unknown') AS version, COUNT(*) AS n FROM installations WHERE revoked_at IS NULL GROUP BY version ORDER BY n DESC");
    const topUsage = this.all("SELECT o.id, o.name, COUNT(*) AS assessments FROM usage_reservations r JOIN organizations o ON o.id = r.org_id WHERE r.period = ? AND r.status IN ('held', 'consumed') GROUP BY o.id ORDER BY assessments DESC LIMIT 10", period);
    const scansByPlan = this.all("SELECT COALESCE(p.name, 'unknown') AS plan, COUNT(*) AS n FROM assessments a LEFT JOIN plans p ON p.id = a.plan_id WHERE a.status != 'blocked' AND a.created_at >= ? GROUP BY plan ORDER BY n DESC", since);
    return { generatedAt: this.iso(), windowDays: days, period, metrics, definitions, revenue, nearLimit, charts: { assessmentsByDay: byDay, newOrganizationsByDay: newOrgs, subscriptionsByPlan: planMix, findingsBySeverity: severity, extensionVersions: versions, usageByOrganization: topUsage, scansByPlan } };
  }
}

/** Verified against when the email is unknown, so a wrong email takes as long as a wrong password. */
const DUMMY_HASH = hashPassword("not-a-real-password-0");

export function isTerminal(s: AssessmentStatus): boolean {
  return TERMINAL.includes(s);
}

/** Who made a settings change, for the settings row (the audit trail records the same actor separately). */
function actorRef(actor: Actor): { id: string | null; label: string } {
  if (actor.kind === "user") return { id: actor.user.id, label: actor.user.email };
  if (actor.kind === "installation") return { id: null, label: `installation ${actor.installation.label}` };
  return { id: null, label: actor.label };
}

/** The audit trail keeps what changed, never a secret: the password is one boolean. */
function redactView(v: MailSettingsView): Record<string, unknown> {
  const { passwordSet, ...rest } = v;
  return { ...rest, password: passwordSet ? "set" : "not set" };
}
