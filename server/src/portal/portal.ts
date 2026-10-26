// SpiderNetra Operations Portal: the business rules. Every HTTP route goes through this class, so authorization,
// tenant isolation, quotas, the assessment lifecycle and the audit trail are enforced in one place. Multi-step
// changes run in a single SQLite write transaction (BEGIN IMMEDIATE), which also serializes quota reservations.
import type { DatabaseSync } from "node:sqlite";
import { ORG_RANK, orgCan, platformCan, PLATFORM_ROLES, type OrgRole, type Permission, type PlatformRole, ORG_ROLES, ORG_MATRIX, PLATFORM_MATRIX } from "./rbac.ts";
import { MODULES, migrate, type Module } from "./schema.ts";
import { hashPassword, newId, newToken, normalizeOrigin, originAuthorized, passwordProblem, sha256, verifyPassword, type ScopeRule } from "./security.ts";

export class PortalError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const notFound = (what = "resource") => new PortalError(404, "not_found", `${what} not found`);
const forbidden = (msg = "you do not have permission to do this") => new PortalError(403, "forbidden", msg);
const invalid = (msg: string) => new PortalError(400, "invalid_request", msg);
const conflict = (code: string, msg: string) => new PortalError(409, code, msg);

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

export type PortalOptions = { now?: () => Date; sessionIdleHours?: number; sessionMaxDays?: number; inviteDays?: number; staleAssessmentMinutes?: number };

export class Portal {
  readonly db: DatabaseSync;
  readonly now: () => Date;
  /** The current request's correlation id, set by the HTTP layer just before a (synchronous) call. */
  correlationId: string | null = null;
  private readonly opts: Required<Omit<PortalOptions, "now">>;

  constructor(db: DatabaseSync, opts: PortalOptions = {}) {
    this.db = db;
    this.now = opts.now ?? (() => new Date());
    this.opts = { sessionIdleHours: opts.sessionIdleHours ?? 12, sessionMaxDays: opts.sessionMaxDays ?? 7, inviteDays: opts.inviteDays ?? 7, staleAssessmentMinutes: opts.staleAssessmentMinutes ?? 120 };
    db.exec("PRAGMA foreign_keys = ON");
    migrate(db, this.now);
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
  login(email: string, password: string): { token: string; user: User } {
    const r = this.one("SELECT * FROM users WHERE email = ?", email.trim().toLowerCase());
    const ok = r ? verifyPassword(password, r.password_hash) : (verifyPassword(password, DUMMY_HASH), false);
    if (!r || !ok || r.status !== "active") {
      this.audit({ kind: "system", label: `sign-in attempt for ${email.trim().slice(0, 254)}` }, { action: "auth.login", resourceType: "user", resourceId: r?.id ?? null, outcome: "denied", reason: !r || !ok ? "wrong email or password" : "account disabled" });
      throw new PortalError(401, "invalid_credentials", "wrong email or password");
    }
    const { token, hash } = newToken("sns_");
    const at = this.iso();
    this.run("INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?)", hash, r.id, at, at, this.iso(this.opts.sessionMaxDays * 86_400_000));
    this.run("UPDATE users SET last_login_at = ? WHERE id = ?", at, r.id);
    const user = this.toUser(r);
    this.audit({ kind: "user", user }, { action: "auth.login", resourceType: "user", resourceId: user.id });
    return { token, user };
  }

  /** The signed-in user for a session token, or null (expired by age or idleness, revoked, or user disabled). */
  sessionUser(token: string | undefined): User | null {
    if (!token) return null;
    const s = this.one("SELECT * FROM sessions WHERE token_hash = ?", sha256(token));
    if (!s || s.revoked_at) return null;
    const now = this.now().getTime();
    if (now > Date.parse(s.expires_at) || now - Date.parse(s.last_seen_at) > this.opts.sessionIdleHours * 3_600_000) return null;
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

  // ---------------------------------------------------------------- plans, subscriptions, entitlements

  private toPlan(r: Row) {
    return { id: r.id as string, name: r.name as string, description: r.description as string, priceMonthlyCents: r.price_monthly_cents as number | null, currency: r.currency as string, maxUsers: r.max_users as number, maxProjects: r.max_projects as number, assessmentsPerMonth: r.assessments_per_month as number, maxConcurrent: r.max_concurrent as number, retentionDays: r.retention_days as number, modules: JSON.parse(r.modules) as Module[], exportAllowed: !!r.export_allowed, trialDays: r.trial_days as number, version: r.version as number, active: !!r.active };
  }

  listPlans() {
    return this.all("SELECT * FROM plans ORDER BY assessments_per_month").map((r) => ({ ...this.toPlan(r), subscribers: Number(this.one("SELECT COUNT(*) AS n FROM subscriptions WHERE plan_id = ?", r.id)!.n) }));
  }

  /** Updates a plan's limits; each change bumps the plan version and is audited with before/after values. */
  updatePlan(actor: Actor, planId: string, patch: Partial<{ description: string; priceMonthlyCents: number | null; currency: string; maxUsers: number; maxProjects: number; assessmentsPerMonth: number; maxConcurrent: number; retentionDays: number; modules: Module[]; exportAllowed: boolean; trialDays: number; active: boolean }>) {
    const r = this.one("SELECT * FROM plans WHERE id = ?", planId);
    if (!r) throw notFound("plan");
    const before = this.toPlan(r);
    const next = { ...before, ...patch };
    for (const k of ["maxUsers", "maxProjects", "assessmentsPerMonth", "maxConcurrent", "retentionDays", "trialDays"] as const) {
      if (!Number.isInteger(next[k]) || next[k] < 0 || next[k] > 10_000_000) throw invalid(`${k} must be a whole number from 0 to 10,000,000`);
    }
    if (next.maxConcurrent < 1) throw invalid("maxConcurrent must be at least 1");
    if (next.priceMonthlyCents !== null && (!Number.isInteger(next.priceMonthlyCents) || next.priceMonthlyCents < 0)) throw invalid("price must be a whole number of cents, or empty");
    if (!/^[A-Z]{3}$/.test(next.currency)) throw invalid("currency must be a 3-letter code");
    if (!next.modules.length || next.modules.some((m) => !MODULES.includes(m))) throw invalid(`modules must be from: ${MODULES.join(", ")}`);
    this.run(
      "UPDATE plans SET description = ?, price_monthly_cents = ?, currency = ?, max_users = ?, max_projects = ?, assessments_per_month = ?, max_concurrent = ?, retention_days = ?, modules = ?, export_allowed = ?, trial_days = ?, active = ?, version = version + 1, updated_at = ? WHERE id = ?",
      next.description, next.priceMonthlyCents, next.currency, next.maxUsers, next.maxProjects, next.assessmentsPerMonth, next.maxConcurrent, next.retentionDays, JSON.stringify(next.modules), next.exportAllowed ? 1 : 0, next.trialDays, next.active ? 1 : 0, this.iso(), planId,
    );
    const after = this.toPlan(this.one("SELECT * FROM plans WHERE id = ?", planId)!);
    this.audit(actor, { action: "plan.update", resourceType: "plan", resourceId: planId, details: { before, after } });
    return after;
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
    const plan = this.toPlan(this.one("SELECT * FROM plans WHERE id = ?", s?.plan_id ?? "plan_starter")!);
    const status = this.effectiveStatus(s);
    const period = this.period();
    const extra = Number(this.one("SELECT COALESCE(SUM(extra_assessments), 0) AS n FROM quota_overrides WHERE org_id = ? AND expires_at > ?", orgId, this.iso())!.n);
    const used = Number(this.one("SELECT COUNT(*) AS n FROM usage_reservations WHERE org_id = ? AND period = ? AND status IN ('held', 'consumed')", orgId, period)!.n);
    const running = Number(this.one("SELECT COUNT(*) AS n FROM usage_reservations WHERE org_id = ? AND status = 'held'", orgId)!.n);
    const limit = plan.assessmentsPerMonth + extra;
    const reasons: string[] = [];
    if (org.status !== "active") reasons.push("organization_suspended");
    if (!["trialing", "active", "past_due", "grace"].includes(status)) reasons.push("subscription_inactive");
    if (used >= limit) reasons.push("quota_exhausted");
    if (running >= plan.maxConcurrent) reasons.push("concurrency_limit");
    const next = new Date(Date.UTC(this.now().getUTCFullYear(), this.now().getUTCMonth() + 1, 1)).toISOString();
    return { orgStatus: org.status as string, plan, subscriptionStatus: status, period, assessments: { limit, base: plan.assessmentsPerMonth, extra, used, remaining: Math.max(0, limit - used), running, maxConcurrent: plan.maxConcurrent, resetsAt: next }, canStart: reasons.length === 0, blockedBy: reasons };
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
      this.run("INSERT INTO assessments (id, org_id, project_id, installation_id, target_origin, modules, safety, status, extension_version, start_key, last_activity_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?)", id, inst.orgId, project.id, inst.id, target, JSON.stringify(input.modules), input.safety, input.extensionVersion ?? null, input.startKey, at, at);
      this.run("INSERT INTO usage_reservations (assessment_id, org_id, period, status, created_at, updated_at) VALUES (?, ?, ?, 'held', ?, ?)", id, inst.orgId, this.period(), at, at);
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
    const subs = this.all("SELECT s.status, s.period_end, s.grace_days, p.name AS plan FROM subscriptions s JOIN plans p ON p.id = s.plan_id");
    const eff = subs.map((s) => ({ plan: s.plan, status: this.effectiveStatus(s), end: s.period_end }));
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
    };
    const byDay = this.all("SELECT substr(created_at, 1, 10) AS day, SUM(status = 'completed') AS completed, SUM(status IN ('failed', 'interrupted', 'cancelled')) AS failed, SUM(status = 'running') AS running FROM assessments WHERE created_at >= ? AND status != 'blocked' GROUP BY day ORDER BY day", since);
    const newOrgs = this.all("SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS n FROM organizations WHERE created_at >= ? GROUP BY day ORDER BY day", since);
    const planMix: Record<string, number> = {};
    for (const s of eff) planMix[s.plan] = (planMix[s.plan] ?? 0) + 1;
    const severity = this.one("SELECT COALESCE(SUM(findings_critical), 0) AS critical, COALESCE(SUM(findings_major), 0) AS major, COALESCE(SUM(findings_minor), 0) AS minor, COALESCE(SUM(findings_info), 0) AS info FROM assessments WHERE created_at >= ?", since)!;
    const versions = this.all("SELECT COALESCE(extension_version, 'unknown') AS version, COUNT(*) AS n FROM installations WHERE revoked_at IS NULL GROUP BY version ORDER BY n DESC");
    const topUsage = this.all("SELECT o.id, o.name, COUNT(*) AS assessments FROM usage_reservations r JOIN organizations o ON o.id = r.org_id WHERE r.period = ? AND r.status IN ('held', 'consumed') GROUP BY o.id ORDER BY assessments DESC LIMIT 10", period);
    return { generatedAt: this.iso(), windowDays: days, period, metrics, definitions, charts: { assessmentsByDay: byDay, newOrganizationsByDay: newOrgs, subscriptionsByPlan: planMix, findingsBySeverity: severity, extensionVersions: versions, usageByOrganization: topUsage } };
  }
}

/** Verified against when the email is unknown, so a wrong email takes as long as a wrong password. */
const DUMMY_HASH = hashPassword("not-a-real-password-0");

export function isTerminal(s: AssessmentStatus): boolean {
  return TERMINAL.includes(s);
}
