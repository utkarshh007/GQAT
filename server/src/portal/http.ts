// HTTP layer for the operations portal: /api/v1/* (JSON) and /portal (the web app). Portal users authenticate with
// an HttpOnly, SameSite=Strict session cookie; state-changing requests must also carry the X-SN-CSRF header and come
// from the portal's own origin. The extension authenticates either with an installation bearer token
// (/api/v1/extension/*) or, for signed-in users, with an extension session bearer token (sne_…) on the user routes;
// bearer requests carry no ambient credentials, so they need no CSRF header.
import { createHash, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { IncomingMessage, ServerResponse } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { type Actor, type Installation, Portal, PortalError, type User } from "./portal.ts";
import { layout as mailLayout, testMail, type Notifier } from "./notify.ts";
import { probe, sendOnce, type MailConfig } from "../mailer.ts";
import { ORG_ROLES, PLATFORM_ROLES, type OrgRole, type Permission } from "./rbac.ts";
import { MODULES } from "./schema.ts";

const UI_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "portal-ui");
const UI_FILES: Record<string, string> = {
  "/portal": "index.html",
  "/portal/": "index.html",
  "/portal/app.js": "app.js",
  "/portal/app.css": "app.css",
  "/portal/logo.svg": "logo.svg",
  "/portal/checkout.html": "checkout.html",
  "/portal/checkout.js": "checkout.js",
};
const UI_TYPES: Record<string, string> = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8", svg: "image/svg+xml" };

export const SESSION_COOKIE = "sn_session";

export type PortalHttpDeps = {
  portal: Portal;
  readJson: (req: IncomingMessage) => Promise<unknown>;
  isAllowedExtensionOrigin: (origin: string) => boolean;
  /** The portal's public origin (e.g. https://portal.example.com); when unset it is taken from the Host header. */
  publicOrigin?: string;
  secureCookies?: boolean;
  /** Account emails after a sign-up or sign-in; unset: none. */
  notifier?: Notifier;
  /** The shared mailer, used to email a password-reset link when outgoing email is configured. */
  mailer?: { enabled: boolean; send(mail: { to: string; subject: string; text: string; html: string; replyTo?: string; kind?: string }): void };
};

type Ctx = { req: IncomingMessage; url: URL; params: string[]; body: any; user: User | null; installation: Installation | null; token?: string };
type Handler = (c: Ctx) => unknown | Promise<unknown>;
type Route = { method: string; pattern: RegExp; auth: "none" | "user" | "installation"; handler: Handler };

// Login attempts: at most 3 per email+address in 15 minutes (in memory, per process). After the third wrong
// password the address is refused until the window passes, whether or not the email exists.
/** Wrong passwords allowed for one email and address inside the window before sign-in is refused. */
export const MAX_SIGNIN_ATTEMPTS = 3;
/** The ceiling on every other counted action in this file: nothing may be done more than five times per window. */
const MAX_REQUESTS = 5;
const attempts = new Map<string, number[]>();
function tooManyAttempts(key: string, now: number): boolean {
  const recent = (attempts.get(key) ?? []).filter((t) => now - t < 15 * 60_000);
  attempts.set(key, recent);
  if (attempts.size > 10_000) attempts.clear();
  return recent.length >= MAX_SIGNIN_ATTEMPTS;
}

// Other abuse limits (in memory, per process): sign-ups per address, checkouts per user, and the rest. Every one
// of them allows at most MAX_REQUESTS in its window; only the window differs.
const buckets = new Map<string, number[]>();
function limited(key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const recent = (buckets.get(key) ?? []).filter((t) => now - t < windowMs);
  if (buckets.size > 20_000) buckets.clear();
  if (recent.length >= max) {
    buckets.set(key, recent);
    return true;
  }
  recent.push(now);
  buckets.set(key, recent);
  return false;
}

const reason = z.string().trim().min(1, "a reason is required").max(500);
const S = {
  login: z.object({ email: z.string().max(254), password: z.string().max(200) }),
  accept: z.object({ token: z.string().max(200), name: z.string().max(120).optional(), password: z.string().max(200) }),
  token: z.object({ token: z.string().max(200) }),
  createOrg: z.object({ name: z.string().max(120), ownerEmail: z.string().max(254), planId: z.string().max(60), trial: z.boolean().optional() }),
  status: z.object({ status: z.enum(["active", "suspended"]), reason }),
  userStatus: z.object({ status: z.enum(["active", "disabled"]), reason }),
  platformRole: z.object({ role: z.enum(PLATFORM_ROLES).nullable(), reason }),
  subscription: z.object({ planId: z.string().max(60).optional(), status: z.enum(["trialing", "active", "past_due", "cancelled"]).optional(), periodEnd: z.string().max(40).optional(), graceDays: z.number().int().optional(), reason }),
  override: z.object({ extraAssessments: z.number().int(), reason, expiresAt: z.string().max(40) }),
  plan: z.object({ name: z.string().max(60).optional(), description: z.string().max(500).optional(), price: z.number().int().nullable().optional(), quotaMode: z.enum(["monthly", "term"]).optional(), validityDays: z.number().int().optional(), scanQuota: z.number().int().optional(), billingInterval: z.enum(["one_time", "week", "month", "year", "custom"]).optional(), selfServe: z.boolean().optional(), isFree: z.boolean().optional(), carryOver: z.boolean().optional(), sort: z.number().int().optional(), currency: z.string().max(3).optional(), maxUsers: z.number().int().optional(), maxProjects: z.number().int().optional(), assessmentsPerMonth: z.number().int().optional(), maxConcurrent: z.number().int().optional(), retentionDays: z.number().int().optional(), modules: z.array(z.enum(MODULES)).optional(), exportAllowed: z.boolean().optional(), trialDays: z.number().int().optional(), active: z.boolean().optional() }).strict(),
  invite: z.object({ email: z.string().max(254), role: z.enum(ORG_ROLES) }),
  role: z.object({ role: z.enum(ORG_ROLES) }),
  reasonOnly: z.object({ reason }),
  project: z.object({ name: z.string().max(120), description: z.string().max(500).optional(), environment: z.enum(["development", "qa", "staging", "production"]) }),
  scope: z.object({ origin: z.string().max(300), includeSubdomains: z.boolean().optional(), reason }),
  installation: z.object({ label: z.string().max(80) }),
  start: z.object({ projectId: z.string().max(60), targetUrl: z.string().max(2000), modules: z.array(z.string().max(20)).max(10), safety: z.enum(["safe", "standard", "full"]), extensionVersion: z.string().max(40).optional(), startKey: z.string().max(100) }),
  event: z.object({ idempotencyKey: z.string().min(1).max(100), type: z.enum(["progress", "page", "finding", "log"]), data: z.record(z.string(), z.unknown()) }),
  register: z.object({ name: z.string().max(120), email: z.string().max(254), password: z.string().max(200), company: z.string().max(120).optional(), client: z.enum(["extension", "portal"]) }),
  email: z.object({ email: z.string().max(254) }),
  reset: z.object({ token: z.string().max(200), password: z.string().max(200) }),
  scan: z.object({ orgId: z.string().max(60).optional(), targetUrl: z.string().max(2000), scopeOrigins: z.array(z.string().max(300)).max(9).optional(), modules: z.array(z.string().max(20)).min(1).max(10), safety: z.enum(["safe", "standard", "full"]), startKey: z.string().max(100), extensionVersion: z.string().max(40).optional(), authorizationConfirmed: z.boolean().optional() }),
  checkout: z.object({ planId: z.string().max(60), orgId: z.string().max(60).optional() }),
  checkoutRef: z.object({ paymentId: z.string().max(60), token: z.string().max(200) }),
  verify: z.object({ paymentId: z.string().max(60), token: z.string().max(200), razorpayOrderId: z.string().max(100), razorpayPaymentId: z.string().max(100), razorpaySignature: z.string().max(200) }),
  fail: z.object({ paymentId: z.string().max(60), token: z.string().max(200), reason: z.string().max(300), cancelled: z.boolean().optional() }),
  devComplete: z.object({ paymentId: z.string().max(60), token: z.string().max(200), outcome: z.enum(["paid", "failed"]) }),
  assignPlan: z.object({ planId: z.string().max(60), reason, carryOver: z.boolean().optional() }),
  adjust: z.object({ scansDelta: z.number().int().optional(), daysDelta: z.number().int().optional(), reason }),
  mailSettings: z
    .object({
      enabled: z.boolean().optional(),
      host: z.string().max(260).optional(),
      port: z.number().int().optional(),
      security: z.enum(["tls", "starttls", "none"]).optional(),
      user: z.string().max(254).optional(),
      pass: z.string().max(400).optional(),
      authMethod: z.enum(["auto", "login", "plain", "none"]).optional(),
      fromName: z.string().max(80).optional(),
      fromEmail: z.string().max(254).optional(),
      replyTo: z.string().max(254).optional(),
      rejectUnauthorized: z.boolean().optional(),
      timeoutMs: z.number().int().optional(),
      notifyEmail: z.string().max(254).optional(),
      notices: z.object({ welcome: z.boolean().optional(), signin: z.boolean().optional(), operator: z.boolean().optional() }).strict().optional(),
    })
    .strict(),
  finish: z.object({ status: z.enum(["completed", "failed", "cancelled", "interrupted"]), pages: z.number().optional(), actions: z.number().optional(), findings: z.object({ critical: z.number().optional(), major: z.number().optional(), minor: z.number().optional(), info: z.number().optional() }).optional(), error: z.string().max(500).optional() }),
};

/** A test uses the values on screen, saved or not; an omitted password means "the one already stored". */
const MailTest = z.object({ to: z.string().max(254).optional(), settings: S.mailSettings.optional() }).strict();

function parse<T>(schema: z.ZodType<T>, body: unknown): T {
  const r = schema.safeParse(body);
  if (!r.success) {
    const i = r.error.issues[0]!;
    throw new PortalError(400, "invalid_request", `${i.path.join(".") || "body"}: ${i.message}`);
  }
  return r.data;
}

const int = (v: string | null, d: number) => {
  const n = Number.parseInt(v ?? "", 10);
  return Number.isFinite(n) && n >= 0 ? n : d;
};

export function portalRoutes(deps: PortalHttpDeps) {
  const p = deps.portal;
  const routes: Route[] = [];
  const add = (method: string, path: string, auth: Route["auth"], handler: Handler) => routes.push({ method, pattern: new RegExp(`^${path.replace(/:[a-zA-Z]+/g, "([A-Za-z0-9_-]+)")}$`), auth, handler });

  const me = (c: Ctx) => c.user!;
  const org = (c: Ctx, perm: Permission, write = false) => p.requireOrg(me(c), c.params[0]!, perm, write);
  const admin = (c: Ctx, perm: Permission) => p.requirePlatform(me(c), perm);
  const inst = (c: Ctx) => c.installation!;

  // ---------- auth and invitations ----------
  add("GET", "/api/v1/auth/me", "user", (c) => p.me(me(c)));
  add("POST", "/api/v1/invitations/inspect", "none", (c) => p.inspectInvitation(parse(S.token, c.body).token));

  // ---------- platform administration ----------
  add("GET", "/api/v1/admin/overview", "user", (c) => (admin(c, "platform.organizations.read"), p.platformOverview(Math.min(365, Math.max(1, int(c.url.searchParams.get("days"), 30))))));
  add("GET", "/api/v1/admin/organizations", "user", (c) => (admin(c, "platform.organizations.read"), p.listOrganizations({ q: c.url.searchParams.get("q") ?? undefined, status: c.url.searchParams.get("status") ?? undefined, limit: int(c.url.searchParams.get("limit"), 25), offset: int(c.url.searchParams.get("offset"), 0) })));
  add("POST", "/api/v1/admin/organizations", "user", (c) => {
    const a = admin(c, "platform.organizations.manage");
    const b = parse(S.createOrg, c.body);
    const r = p.createOrganization(a, b);
    return { organization: r.org, ownerInvitation: { acceptPath: `/portal/#/accept/${r.invitation.token}`, expiresAt: r.invitation.expiresAt, note: "No email service is configured: send this link to the owner yourself. It works once." } };
  });
  add("GET", "/api/v1/admin/organizations/:id", "user", (c) => {
    admin(c, "platform.organizations.read");
    const id = c.params[0]!;
    return { ...p.orgOverview(id), members: p.listMembers(id), invitations: p.listInvitations(id), projects: p.listProjects(id), installations: p.listInstallations(id), usage: p.usage(id), audit: platformCanAudit(me(c)) ? p.listAudit({ orgId: id, limit: 50 }) : null };
  });
  add("POST", "/api/v1/admin/organizations/:id/status", "user", (c) => {
    // Authorize before reading the body: a caller who may not do this learns nothing about the schema.
    const a = admin(c, "platform.organizations.manage");
    const b = parse(S.status, c.body);
    return p.setOrganizationStatus(a, c.params[0]!, b.status, b.reason);
  });
  add("POST", "/api/v1/admin/organizations/:id/subscription", "user", (c) => p.setSubscription(admin(c, "platform.subscriptions.manage"), c.params[0]!, parse(S.subscription, c.body)));
  add("POST", "/api/v1/admin/organizations/:id/quota-overrides", "user", (c) => p.addQuotaOverride(admin(c, "platform.quota.override"), c.params[0]!, parse(S.override, c.body)));
  add("GET", "/api/v1/admin/users", "user", (c) => {
    admin(c, "platform.users.read");
    const q = c.url.searchParams;
    return p.listUsersWithPlans({ q: q.get("q") ?? undefined, planId: q.get("plan") ?? undefined, subscription: q.get("subscription") ?? undefined, source: q.get("source") ?? undefined, nearLimit: q.get("nearLimit") === "1", limit: int(q.get("limit"), 25), offset: int(q.get("offset"), 0) });
  });
  add("GET", "/api/v1/admin/users/:id", "user", (c) => (admin(c, "platform.users.read"), p.userDetail(c.params[0]!)));
  add("POST", "/api/v1/admin/users/:id/assign-plan", "user", (c) => {
    const a = admin(c, "platform.subscriptions.manage");
    const b = parse(S.assignPlan, c.body);
    const d = p.userDetail(c.params[0]!);
    if (!d.main) throw new PortalError(409, "no_workspace", "this user has no workspace");
    return p.assignPlan(a, d.main.orgId, b.planId, b.reason, { carryOver: b.carryOver });
  });
  // Upgrade or downgrade a workspace's plan, or increase/decrease its current scan plan (super admin, billing admin).
  add("POST", "/api/v1/admin/organizations/:id/change-plan", "user", (c) => {
    const a = admin(c, "platform.subscriptions.manage");
    const b = parse(S.assignPlan, c.body);
    return p.assignPlan(a, c.params[0]!, b.planId, b.reason, { carryOver: b.carryOver });
  });
  add("POST", "/api/v1/admin/organizations/:id/adjust-plan", "user", (c) => p.adjustTerm(admin(c, "platform.subscriptions.manage"), c.params[0]!, parse(S.adjust, c.body)));
  add("POST", "/api/v1/admin/users/:id/password-reset", "user", (c) => {
    const a = admin(c, "platform.users.manage");
    const r = p.createPasswordReset(a, c.params[0]!);
    const user = p.userById(c.params[0]!);
    // An emailed link has to be absolute: PORTAL_ORIGIN when it is set, otherwise the address this request came to.
    const origin = deps.publicOrigin ?? (c.req.headers.host ? `${deps.secureCookies ? "https" : "http"}://${c.req.headers.host}` : "");
    const url = `${origin}${r.resetPath}`;
    // When email is configured the user gets the link directly; the link is still returned so an admin can pass it on.
    if (deps.mailer?.enabled && user) {
      deps.mailer.send({
        to: user.email,
        kind: "password_reset",
        subject: "Reset your SpiderNetra password",
        text: `Hi ${user.name},\n\nAn administrator started a password reset for your SpiderNetra account.\n\nSet a new password here (the link works once, within 24 hours):\n${url}\n\nIf you did not expect this, reply to this email.\n\nThe SpiderNetra team`,
        html: mailLayout("Reset your password", `<p>Hi ${escapeHtml(user.name)}, an administrator started a password reset for your SpiderNetra account.</p><p><a href="${escapeHtml(url)}" style="display:inline-block;background:#e10600;color:#ffffff;text-decoration:none;font-weight:600;padding:9px 16px;border-radius:6px">Set a new password</a></p><p class="small" style="color:#617086;font-size:13px">The link works once, within 24 hours. If you did not expect this, reply to this email.</p>`),
      });
    }
    return { ...r, url, emailed: !!(deps.mailer?.enabled && user), note: deps.mailer?.enabled ? "The link was emailed to the user. It works once, for 24 hours." : "Outgoing email is off (Settings -> Email): send this link to the user yourself. It works once, for 24 hours." };
  });
  add("GET", "/api/v1/admin/payments", "user", (c) => (admin(c, "platform.usage.read"), p.listPayments({ status: c.url.searchParams.get("status") ?? undefined, limit: int(c.url.searchParams.get("limit"), 25), offset: int(c.url.searchParams.get("offset"), 0) })));
  add("POST", "/api/v1/admin/plans", "user", (c) => {
    const a = admin(c, "platform.plans.manage");
    const b = parse(S.plan, c.body);
    if (!b.name) throw new PortalError(400, "invalid_request", "name: required");
    return p.createPlan(a, { ...b, name: b.name });
  });
  add("POST", "/api/v1/admin/users/:id/status", "user", (c) => {
    const a = admin(c, "platform.users.manage") as Actor & { kind: "user" };
    const b = parse(S.userStatus, c.body);
    p.setUserStatus(a, c.params[0]!, b.status, b.reason);
    return { ok: true };
  });
  add("POST", "/api/v1/admin/users/:id/platform-role", "user", (c) => {
    const a = admin(c, "platform.admins.manage") as Actor & { kind: "user" };
    const b = parse(S.platformRole, c.body);
    p.setPlatformRole(a, c.params[0]!, b.role, b.reason);
    return { ok: true };
  });
  add("GET", "/api/v1/admin/plans", "user", (c) => (admin(c, "platform.organizations.read"), p.listPlans()));
  add("PATCH", "/api/v1/admin/plans/:id", "user", (c) => p.updatePlan(admin(c, "platform.plans.manage"), c.params[0]!, parse(S.plan, c.body)));
  add("GET", "/api/v1/admin/assessments", "user", (c) => (admin(c, "platform.assessments.read"), p.listAssessments({ orgId: c.url.searchParams.get("orgId") ?? undefined, status: c.url.searchParams.get("status") ?? undefined, limit: int(c.url.searchParams.get("limit"), 25), offset: int(c.url.searchParams.get("offset"), 0) })));
  // ---------- platform settings: outgoing email (SMTP) ----------
  add("GET", "/api/v1/admin/settings/email", "user", (c) => (admin(c, "platform.settings.read"), p.mailSettings()));
  add("PATCH", "/api/v1/admin/settings/email", "user", (c) => p.updateMailSettings(admin(c, "platform.settings.manage"), parse(S.mailSettings, c.body)));
  add("POST", "/api/v1/admin/settings/email/revert", "user", (c) => p.resetMailSettings(admin(c, "platform.settings.manage"), parse(S.reasonOnly, c.body).reason));
  add("GET", "/api/v1/admin/settings/email/log", "user", (c) => (admin(c, "platform.settings.read"), p.mailLog(int(c.url.searchParams.get("limit"), 50))));
  // Connects, greets, upgrades to TLS and signs in, then quits without sending: the quickest way to find a typo.
  add("POST", "/api/v1/admin/settings/email/test", "user", async (c) => {
    const a = admin(c, "platform.settings.manage");
    const b = parse(MailTest, c.body ?? {});
    const cfg = p.mailDraft(b.settings ?? {});
    rateLimitMailTest(c);
    try {
      const r = await probe(cfg);
      p.auditMailTest(a, { action: "settings.mail_test", host: cfg.host, ok: true, details: { port: cfg.port, security: cfg.security, authenticated: r.authenticated, ms: r.ms } });
      return r;
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      p.auditMailTest(a, { action: "settings.mail_test", host: cfg.host, ok: false, error: message, details: { port: cfg.port, security: cfg.security } });
      throw new PortalError(502, "smtp_failed", message);
    }
  });
  // Sends one real message with those settings and records it in the mail log like any other.
  add("POST", "/api/v1/admin/settings/email/test-send", "user", async (c) => {
    const a = admin(c, "platform.settings.manage") as Actor & { kind: "user" };
    const b = parse(MailTest, c.body ?? {});
    const cfg = p.mailDraft(b.settings ?? {});
    const to = (b.to ?? a.user.email).trim();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(to)) throw new PortalError(400, "invalid_request", "to: enter the address to send the test to");
    rateLimitMailTest(c);
    const mail = testMail(to, mailFacts(cfg, a.user.email));
    const started = Date.now();
    try {
      const ms = await sendOnce(cfg, mail);
      p.recordMail({ to, subject: mail.subject, kind: "test", status: "sent", host: cfg.host, ms });
      p.auditMailTest(a, { action: "settings.mail_test_send", host: cfg.host, to, ok: true, details: { port: cfg.port, security: cfg.security, ms } });
      return { ok: true, to, ms, host: cfg.host, port: cfg.port, security: cfg.security };
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      p.recordMail({ to, subject: mail.subject, kind: "test", status: "failed", error: message, host: cfg.host, ms: Date.now() - started });
      p.auditMailTest(a, { action: "settings.mail_test_send", host: cfg.host, to, ok: false, error: message, details: { port: cfg.port, security: cfg.security } });
      throw new PortalError(502, "smtp_failed", message);
    }
  });

  add("GET", "/api/v1/admin/audit", "user", (c) => (admin(c, "platform.audit.read"), p.listAudit({ orgId: c.url.searchParams.get("orgId") ?? undefined, action: c.url.searchParams.get("action") ?? undefined, before: int(c.url.searchParams.get("before"), 0) || undefined, limit: int(c.url.searchParams.get("limit"), 50) })));

  // ---------- customer workspace ----------
  add("GET", "/api/v1/orgs/:orgId/overview", "user", (c) => (org(c, "organizations.read"), p.orgOverview(c.params[0]!)));
  add("GET", "/api/v1/orgs/:orgId/members", "user", (c) => (org(c, "organizations.read"), p.listMembers(c.params[0]!)));
  add("PATCH", "/api/v1/orgs/:orgId/members/:userId", "user", (c) => {
    const { actor } = org(c, "members.manage", true);
    p.changeRole(actor as Actor & { kind: "user" }, c.params[0]!, c.params[1]!, parse(S.role, c.body).role as OrgRole);
    return p.listMembers(c.params[0]!);
  });
  add("POST", "/api/v1/orgs/:orgId/members/:userId/remove", "user", (c) => {
    const self = c.params[1] === me(c).id;
    const { actor } = org(c, self ? "organizations.read" : "members.manage", true);
    p.removeMember(actor as Actor & { kind: "user" }, c.params[0]!, c.params[1]!);
    return { ok: true };
  });
  add("POST", "/api/v1/orgs/:orgId/members/:userId/transfer-ownership", "user", (c) => {
    const { actor } = org(c, "members.manage", true);
    p.transferOwnership(actor as Actor & { kind: "user" }, c.params[0]!, c.params[1]!);
    return p.listMembers(c.params[0]!);
  });
  add("GET", "/api/v1/orgs/:orgId/invitations", "user", (c) => (org(c, "members.invite"), p.listInvitations(c.params[0]!)));
  add("POST", "/api/v1/orgs/:orgId/invitations", "user", (c) => {
    const { actor } = org(c, "members.invite", true);
    const b = parse(S.invite, c.body);
    const inv = p.createInvitation(actor, c.params[0]!, b.email, b.role as OrgRole);
    return { id: inv.id, acceptPath: `/portal/#/accept/${inv.token}`, expiresAt: inv.expiresAt, note: "No email service is configured: send this link to the person yourself. It works once." };
  });
  add("POST", "/api/v1/orgs/:orgId/invitations/:id/revoke", "user", (c) => {
    const { actor } = org(c, "members.invite", true);
    p.revokeInvitation(actor, c.params[0]!, c.params[1]!);
    return { ok: true };
  });
  add("GET", "/api/v1/orgs/:orgId/projects", "user", (c) => (org(c, "organizations.read"), p.listProjects(c.params[0]!)));
  add("POST", "/api/v1/orgs/:orgId/projects", "user", (c) => p.createProject(org(c, "projects.manage", true).actor, c.params[0]!, parse(S.project, c.body)));
  add("POST", "/api/v1/orgs/:orgId/projects/:projectId/archive", "user", (c) => {
    p.archiveProject(org(c, "projects.manage", true).actor, c.params[0]!, c.params[1]!, parse(S.reasonOnly, c.body).reason);
    return { ok: true };
  });
  add("POST", "/api/v1/orgs/:orgId/projects/:projectId/scopes", "user", (c) => p.addScope(org(c, "scopes.manage", true).actor, c.params[0]!, c.params[1]!, parse(S.scope, c.body)));
  add("POST", "/api/v1/orgs/:orgId/projects/:projectId/scopes/:scopeId/remove", "user", (c) => {
    p.removeScope(org(c, "scopes.manage", true).actor, c.params[0]!, c.params[1]!, c.params[2]!, parse(S.reasonOnly, c.body).reason);
    return { ok: true };
  });
  add("GET", "/api/v1/orgs/:orgId/installations", "user", (c) => (org(c, "installations.manage"), p.listInstallations(c.params[0]!)));
  add("POST", "/api/v1/orgs/:orgId/installations", "user", (c) => {
    const r = p.createInstallation(org(c, "installations.manage", true).actor, c.params[0]!, parse(S.installation, c.body).label);
    return { id: r.id, token: r.token, note: "Copy this token into the extension's Settings now. It is shown only once." };
  });
  add("POST", "/api/v1/orgs/:orgId/installations/:id/revoke", "user", (c) => {
    p.revokeInstallation(org(c, "installations.manage", true).actor, c.params[0]!, c.params[1]!, parse(S.reasonOnly, c.body).reason);
    return { ok: true };
  });
  add("GET", "/api/v1/orgs/:orgId/assessments", "user", (c) => (org(c, "assessments.read"), p.listAssessments({ orgId: c.params[0]!, projectId: c.url.searchParams.get("projectId") ?? undefined, status: c.url.searchParams.get("status") ?? undefined, limit: int(c.url.searchParams.get("limit"), 25), offset: int(c.url.searchParams.get("offset"), 0) })));
  add("POST", "/api/v1/orgs/:orgId/assessments/:id/cancel", "user", (c) => p.cancelAssessment(org(c, "assessments.execute", false).actor, c.params[0]!, c.params[1]!, parse(S.reasonOnly, c.body).reason));
  add("GET", "/api/v1/orgs/:orgId/usage", "user", (c) => (org(c, "usage.read"), p.usage(c.params[0]!, /^\d{4}-\d{2}$/.test(c.url.searchParams.get("period") ?? "") ? c.url.searchParams.get("period")! : undefined)));
  add("GET", "/api/v1/orgs/:orgId/subscription", "user", (c) => (org(c, "subscriptions.read"), { subscription: p.subscription(c.params[0]!), entitlements: p.entitlements(c.params[0]!) }));
  add("GET", "/api/v1/orgs/:orgId/payments", "user", (c) => (org(c, "subscriptions.read"), p.listPayments({ orgId: c.params[0]!, limit: 50 })));
  add("GET", "/api/v1/orgs/:orgId/audit", "user", (c) => (org(c, "audit.read"), p.listAudit({ orgId: c.params[0]!, before: int(c.url.searchParams.get("before"), 0) || undefined, limit: int(c.url.searchParams.get("limit"), 50) })));

  // ---------- extension (installation token) ----------
  add("GET", "/api/v1/extension/policy", "installation", (c) => p.extensionPolicy(inst(c), c.url.searchParams.get("version") ?? undefined));
  add("POST", "/api/v1/extension/assessments", "installation", (c) => p.startAssessment(inst(c), parse(S.start, c.body)));
  add("POST", "/api/v1/extension/assessments/:id/events", "installation", (c) => p.recordEvent(inst(c), c.params[0]!, parse(S.event, c.body)));
  add("POST", "/api/v1/extension/assessments/:id/finish", "installation", (c) => p.finishAssessment(inst(c), c.params[0]!, parse(S.finish, c.body)));

  // ---------- self-serve accounts (signed in from the extension or the portal) ----------
  const addr = (req: IncomingMessage) => req.socket.remoteAddress ?? "";
  const tooMany = (msg: string) => new PortalError(429, "rate_limited", msg);
  add("GET", "/api/v1/plans", "none", () => p.publicPlans());
  add("POST", "/api/v1/auth/password-reset/request", "none", (c) => {
    if (limited(`pwreq|${addr(c.req)}`, MAX_REQUESTS, 3_600_000)) throw tooMany("too many requests; try again later");
    p.requestPasswordReset(parse(S.email, c.body).email);
    return { ok: true, message: "If this email has an account, our team has been notified. Email reset is not set up yet: contact support to get a reset link." };
  });
  add("GET", "/api/v1/account", "user", (c) => p.account(me(c), c.url.searchParams.get("orgId") ?? undefined));
  add("POST", "/api/v1/account/scans", "user", (c) => {
    if (limited(`scan|${me(c).id}`, MAX_REQUESTS, 60_000)) throw tooMany("too many scan requests; slow down");
    return p.startUserScan(me(c), parse(S.scan, c.body));
  });
  add("POST", "/api/v1/account/scans/:id/events", "user", (c) => p.recordEvent(p.userScanInstallation(me(c), c.params[0]!), c.params[0]!, parse(S.event, c.body)));
  add("POST", "/api/v1/account/scans/:id/finish", "user", (c) => p.finishAssessment(p.userScanInstallation(me(c), c.params[0]!), c.params[0]!, parse(S.finish, c.body)));
  add("GET", "/api/v1/account/payments", "user", (c) => p.listPayments({ userId: me(c).id, limit: 50 }));
  add("POST", "/api/v1/account/checkout", "user", async (c) => {
    if (limited(`checkout|${me(c).id}`, MAX_REQUESTS, 3_600_000)) throw tooMany("too many checkout attempts; try again later");
    const corr = p.correlationId;
    const r = await p.createCheckout(me(c), parse(S.checkout, c.body));
    p.correlationId = corr;
    return r;
  });
  // The checkout page authenticates with the payment's one-time checkout token (from the URL fragment).
  add("POST", "/api/v1/checkout/session", "none", (c) => {
    const b = parse(S.checkoutRef, c.body);
    return p.checkoutSession(b.paymentId, b.token);
  });
  add("POST", "/api/v1/checkout/verify", "none", (c) => {
    if (limited(`verify|${addr(c.req)}`, MAX_REQUESTS, 3_600_000)) throw tooMany("too many attempts");
    const b = parse(S.verify, c.body);
    return p.verifyCheckout(b.paymentId, b.token, { providerOrderId: b.razorpayOrderId, providerPaymentId: b.razorpayPaymentId, signature: b.razorpaySignature });
  });
  add("POST", "/api/v1/checkout/fail", "none", (c) => {
    const b = parse(S.fail, c.body);
    return p.failCheckout(b.paymentId, b.token, b.reason, b.cancelled);
  });
  add("POST", "/api/v1/checkout/dev-complete", "none", (c) => {
    const b = parse(S.devComplete, c.body);
    return p.devCompleteCheckout(b.paymentId, b.token, b.outcome);
  });

  /** A Razorpay webhook: the signature over the raw body is checked before anything is read from it. */
  async function razorpayWebhook(req: IncomingMessage) {
    const raw = await readRaw(req, 1_000_000);
    const sig = String(req.headers["x-razorpay-signature"] ?? "");
    if (p.payments?.name !== "razorpay" || !sig || !p.payments.verifyWebhook(raw, sig)) throw new PortalError(400, "invalid_signature", "webhook signature invalid");
    let ev: { event?: string; payload?: { payment?: { entity?: { id?: string; order_id?: string; error_description?: string } }; refund?: { entity?: { payment_id?: string } }; order?: { entity?: { id?: string } } } };
    try {
      ev = JSON.parse(raw);
    } catch {
      throw new PortalError(400, "invalid_request", "webhook body is not JSON");
    }
    const pay = ev.payload?.payment?.entity;
    const eventId = String(req.headers["x-razorpay-event-id"] ?? "") || createHash("sha256").update(raw).digest("hex");
    return p.handleWebhook("razorpay", eventId.slice(0, 100), String(ev.event ?? "unknown"), {
      orderId: pay?.order_id ?? ev.payload?.order?.entity?.id,
      paymentId: pay?.id ?? ev.payload?.refund?.entity?.payment_id,
      reason: pay?.error_description,
    });
  }

  const signedIn = (req: IncomingMessage, user: User, client: "extension" | "portal") =>
    deps.notifier?.signin({ name: user.name, email: user.email, client, ip: addr(req), userAgent: String(req.headers["user-agent"] ?? "") });
  const expectedOrigin = (req: IncomingMessage) => deps.publicOrigin ?? `${deps.secureCookies ? "https" : "http"}://${req.headers.host ?? ""}`;
  const cookie = (token: string, maxAge: number) => `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${deps.secureCookies ? "; Secure" : ""}`;

  /** Handles a portal request. Returns the status sent, or null when the path is not the portal's. */
  return async function handle(req: IncomingMessage, res: ServerResponse): Promise<number | null> {
    const url = new URL(req.url ?? "/", "http://localhost");
    const path = url.pathname;
    if (UI_FILES[path]) return serveUi(res, UI_FILES[path]!, req.method ?? "GET");
    if (!path.startsWith("/api/v1/")) return null;
    const correlationId = randomUUID();
    res.setHeader("X-Correlation-Id", correlationId);
    try {
      const origin = req.headers.origin;
      const fromExtension = origin !== undefined && deps.isAllowedExtensionOrigin(origin);
      if (path.startsWith("/api/v1/extension/") && origin !== undefined && !fromExtension) throw new PortalError(403, "origin_not_allowed", "origin not allowed");
      // The extension may call the API cross-origin (it authenticates with bearer tokens, never cookies).
      if (fromExtension) {
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Vary", "Origin");
        if (req.method === "OPTIONS") {
          res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
          res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
          res.setHeader("Access-Control-Max-Age", "600");
          res.writeHead(204).end();
          return 204;
        }
      }
      // ---- self-serve sign-up and extension sign-in (bearer tokens), password reset, payment webhooks
      if (path === "/api/v1/auth/register" || path === "/api/v1/auth/extension/login" || path === "/api/v1/auth/extension/logout" || path === "/api/v1/auth/password-reset/complete" || path === "/api/v1/billing/webhooks/razorpay") {
        if (req.method !== "POST") throw new PortalError(405, "method_not_allowed", "method not allowed");
        if (path === "/api/v1/billing/webhooks/razorpay") return json(res, 200, await razorpayWebhook(req));
        if (path === "/api/v1/auth/extension/logout") {
          const t = /^Bearer\s+(sne_\S+)$/i.exec(req.headers.authorization ?? "")?.[1];
          if (t) p.logout(t);
          return json(res, 200, { ok: true });
        }
        const body = await deps.readJson(req);
        p.correlationId = correlationId;
        if (path === "/api/v1/auth/password-reset/complete") {
          if (limited(`reset|${addr(req)}`, MAX_REQUESTS, 3_600_000)) throw tooMany("too many attempts; try again later");
          const b = parse(S.reset, body);
          p.completePasswordReset(b.token, b.password);
          return json(res, 200, { ok: true });
        }
        if (path === "/api/v1/auth/register") {
          const b = parse(S.register, body);
          if (b.client === "portal") csrf(req, expectedOrigin(req));
          if (limited(`register|${addr(req)}`, MAX_REQUESTS, 3_600_000)) throw tooMany("too many sign-ups from this address; try again later");
          const user = p.register({ name: b.name, email: b.email, password: b.password, company: b.company, source: b.client });
          const session = p.login(user.email, b.password, b.client === "extension" ? "extension" : "portal");
          const acct = p.account(user);
          deps.notifier?.signup({ name: user.name, email: user.email, company: b.company?.trim() || undefined, source: b.client, plan: acct.plan?.name ?? "Free", scans: acct.scans?.total ?? null });
          if (b.client === "extension") return json(res, 200, { token: session.token, account: acct });
          res.setHeader("Set-Cookie", cookie(session.token, 7 * 86_400));
          return json(res, 200, p.me(user));
        }
        const b = parse(S.login, body);
        const key = `${b.email.trim().toLowerCase()}|${addr(req)}`;
        if (tooManyAttempts(key, Date.now())) throw new PortalError(429, "too_many_attempts", `too many sign-in attempts (${MAX_SIGNIN_ATTEMPTS} allowed); wait 15 minutes`);
        let session: { token: string; user: User };
        try {
          session = p.login(b.email, b.password, "extension");
        } catch (e) {
          attempts.get(key)!.push(Date.now());
          throw e;
        }
        signedIn(req, session.user, "extension");
        return json(res, 200, { token: session.token, account: p.account(session.user) });
      }
      // ---- session endpoints that set or clear the cookie
      if (path === "/api/v1/auth/login" || path === "/api/v1/auth/logout" || path === "/api/v1/invitations/accept") {
        if (req.method !== "POST") throw new PortalError(405, "method_not_allowed", "method not allowed");
        csrf(req, expectedOrigin(req));
        if (path === "/api/v1/auth/logout") {
          const t = readCookie(req, SESSION_COOKIE);
          if (t) p.logout(t);
          res.setHeader("Set-Cookie", cookie("", 0));
          return json(res, 200, { ok: true });
        }
        const body = await deps.readJson(req);
        p.correlationId = correlationId;
        let session: { token: string; user: User };
        if (path === "/api/v1/invitations/accept") {
          const b = parse(S.accept, body);
          const user = p.acceptInvitation(b.token, { name: b.name, password: b.password });
          session = p.login(user.email, b.password);
        } else {
          const b = parse(S.login, body);
          const key = `${b.email.trim().toLowerCase()}|${req.socket.remoteAddress ?? ""}`;
          if (tooManyAttempts(key, Date.now())) throw new PortalError(429, "too_many_attempts", `too many sign-in attempts (${MAX_SIGNIN_ATTEMPTS} allowed); wait 15 minutes`);
          try {
            session = p.login(b.email, b.password);
          } catch (e) {
            attempts.get(key)!.push(Date.now());
            throw e;
          }
          signedIn(req, session.user, "portal");
        }
        res.setHeader("Set-Cookie", cookie(session.token, 7 * 86_400));
        return json(res, 200, p.me(session.user));
      }
      const route = routes.find((r) => r.pattern.test(path) && r.method === req.method);
      if (!route) {
        if (routes.some((r) => r.pattern.test(path))) throw new PortalError(405, "method_not_allowed", "method not allowed");
        throw new PortalError(404, "not_found", "not found");
      }
      const params = route.pattern.exec(path)!.slice(1);
      const ctx: Ctx = { req, url, params, body: undefined, user: null, installation: null };
      if (route.auth === "user") {
        const bearer = /^Bearer\s+(sne_\S+)$/i.exec(req.headers.authorization ?? "")?.[1];
        ctx.user = bearer ? p.sessionUser(bearer, "extension") : p.sessionUser(readCookie(req, SESSION_COOKIE));
        if (!ctx.user) throw new PortalError(401, "not_signed_in", "sign in to continue");
        if (!bearer && req.method !== "GET") csrf(req, expectedOrigin(req));
      } else if (route.auth === "installation") {
        const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? "");
        ctx.installation = p.installationByToken(m?.[1]);
        if (!ctx.installation) throw new PortalError(401, "invalid_installation", "unknown or revoked installation token");
      }
      if (req.method !== "GET") ctx.body = await deps.readJson(req);
      p.correlationId = correlationId;
      const out = await route.handler(ctx);
      return json(res, 200, out);
    } catch (e) {
      if (e instanceof PortalError) return json(res, e.status, { error: { code: e.code, message: e.message, correlationId } });
      const status = (e as { status?: number }).status;
      if (typeof status === "number" && status >= 400 && status < 500) return json(res, status, { error: { code: "invalid_request", message: (e as Error).message, correlationId } });
      throw e;
    } finally {
      p.correlationId = null;
    }
  };
}

async function readRaw(req: IncomingMessage, limit: number): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > limit) throw new PortalError(413, "too_large", "request body too large");
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function platformCanAudit(u: User): boolean {
  return !!u.platformRole && ["super_admin", "security_auditor"].includes(u.platformRole);
}

/** Cookie-authenticated writes must carry X-SN-CSRF (a cross-site form cannot set it) and, if sent, our own Origin. */
function csrf(req: IncomingMessage, expected: string): void {
  if (req.headers["x-sn-csrf"] !== "1") throw new PortalError(403, "csrf", "missing X-SN-CSRF header");
  const origin = req.headers.origin;
  if (origin !== undefined && origin !== expected) throw new PortalError(403, "csrf", "cross-origin request refused");
}

export function readCookie(req: IncomingMessage, name: string): string | undefined {
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=") || undefined;
  }
  return undefined;
}

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

function json(res: ServerResponse, status: number, body: unknown): number {
  if (res.headersSent) return status;
  const payload = JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": Buffer.byteLength(payload), "Cache-Control": "no-store", ...SECURITY_HEADERS });
  res.end(payload);
  return status;
}

async function serveUi(res: ServerResponse, file: string, method: string): Promise<number> {
  if (method !== "GET" && method !== "HEAD") return json(res, 405, { error: { code: "method_not_allowed", message: "method not allowed" } });
  const body = await readFile(join(UI_DIR, file));
  res.writeHead(200, {
    "Content-Type": UI_TYPES[file.split(".").pop()!] ?? "application/octet-stream",
    "Content-Length": body.length,
    "Cache-Control": file.endsWith(".html") ? "no-store" : "no-cache",
    // The checkout page also loads Razorpay Checkout (script and frames from razorpay.com) and nothing else.
    "Content-Security-Policy": file === "checkout.html"
      ? "default-src 'self'; script-src 'self' https://checkout.razorpay.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://*.razorpay.com; connect-src 'self' https://*.razorpay.com; frame-src https://api.razorpay.com https://checkout.razorpay.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
      : "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    ...SECURITY_HEADERS,
  });
  res.end(method === "HEAD" ? undefined : body);
  return 200;
}

/** At most 5 connection tests or test sends per administrator every 10 minutes: each one opens a real connection. */
function rateLimitMailTest(c: Ctx): void {
  if (limited(`mailtest:${c.user!.id}`, MAX_REQUESTS, 10 * 60_000)) throw new PortalError(429, "rate_limited", "too many email tests: wait a few minutes and try again");
}

/** What the test email reports back, so the person reading it can see which server and settings delivered it. */
function mailFacts(cfg: MailConfig, requestedBy: string): [string, string][] {
  const security = cfg.security === "tls" ? "TLS (implicit)" : cfg.security === "starttls" ? "STARTTLS" : "none";
  return [
    ["SMTP server", `${cfg.host}:${cfg.port}`],
    ["Encryption", security],
    ["Authentication", cfg.authMethod === "none" || !cfg.user ? "none" : `${cfg.authMethod} as ${cfg.user}`],
    ["From", `${cfg.fromName} <${cfg.fromEmail}>`],
    ["Requested by", requestedBy],
    ["When", new Date().toUTCString()],
  ];
}

const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]!);
