// HTTP layer for the operations portal: /api/v1/* (JSON) and /portal (the web app). Portal users authenticate with
// an HttpOnly, SameSite=Strict session cookie; state-changing requests must also carry the X-SN-CSRF header and come
// from the portal's own origin. The extension authenticates with an installation bearer token on /api/v1/extension/*.
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { IncomingMessage, ServerResponse } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { type Actor, type Installation, Portal, PortalError, type User } from "./portal.ts";
import { ORG_ROLES, PLATFORM_ROLES, type OrgRole, type Permission } from "./rbac.ts";
import { MODULES } from "./schema.ts";

const UI_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "portal-ui");
const UI_FILES: Record<string, string> = {
  "/portal": "index.html",
  "/portal/": "index.html",
  "/portal/app.js": "app.js",
  "/portal/app.css": "app.css",
  "/portal/logo.svg": "logo.svg",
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
};

type Ctx = { req: IncomingMessage; url: URL; params: string[]; body: any; user: User | null; installation: Installation | null; token?: string };
type Handler = (c: Ctx) => unknown;
type Route = { method: string; pattern: RegExp; auth: "none" | "user" | "installation"; handler: Handler };

// Login attempts: at most 10 per email+address in 15 minutes (in memory, per process).
const attempts = new Map<string, number[]>();
function tooManyAttempts(key: string, now: number): boolean {
  const recent = (attempts.get(key) ?? []).filter((t) => now - t < 15 * 60_000);
  attempts.set(key, recent);
  if (attempts.size > 10_000) attempts.clear();
  return recent.length >= 10;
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
  plan: z.object({ description: z.string().max(500).optional(), priceMonthlyCents: z.number().int().nullable().optional(), currency: z.string().max(3).optional(), maxUsers: z.number().int().optional(), maxProjects: z.number().int().optional(), assessmentsPerMonth: z.number().int().optional(), maxConcurrent: z.number().int().optional(), retentionDays: z.number().int().optional(), modules: z.array(z.enum(MODULES)).optional(), exportAllowed: z.boolean().optional(), trialDays: z.number().int().optional(), active: z.boolean().optional() }).strict(),
  invite: z.object({ email: z.string().max(254), role: z.enum(ORG_ROLES) }),
  role: z.object({ role: z.enum(ORG_ROLES) }),
  reasonOnly: z.object({ reason }),
  project: z.object({ name: z.string().max(120), description: z.string().max(500).optional(), environment: z.enum(["development", "qa", "staging", "production"]) }),
  scope: z.object({ origin: z.string().max(300), includeSubdomains: z.boolean().optional(), reason }),
  installation: z.object({ label: z.string().max(80) }),
  start: z.object({ projectId: z.string().max(60), targetUrl: z.string().max(2000), modules: z.array(z.string().max(20)).max(10), safety: z.enum(["safe", "standard", "full"]), extensionVersion: z.string().max(40).optional(), startKey: z.string().max(100) }),
  event: z.object({ idempotencyKey: z.string().min(1).max(100), type: z.enum(["progress", "page", "finding", "log"]), data: z.record(z.string(), z.unknown()) }),
  finish: z.object({ status: z.enum(["completed", "failed", "cancelled", "interrupted"]), pages: z.number().optional(), actions: z.number().optional(), findings: z.object({ critical: z.number().optional(), major: z.number().optional(), minor: z.number().optional(), info: z.number().optional() }).optional(), error: z.string().max(500).optional() }),
};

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
    const b = parse(S.status, c.body);
    return p.setOrganizationStatus(admin(c, "platform.organizations.manage"), c.params[0]!, b.status, b.reason);
  });
  add("POST", "/api/v1/admin/organizations/:id/subscription", "user", (c) => p.setSubscription(admin(c, "platform.subscriptions.manage"), c.params[0]!, parse(S.subscription, c.body)));
  add("POST", "/api/v1/admin/organizations/:id/quota-overrides", "user", (c) => p.addQuotaOverride(admin(c, "platform.quota.override"), c.params[0]!, parse(S.override, c.body)));
  add("GET", "/api/v1/admin/users", "user", (c) => (admin(c, "platform.users.read"), p.listUsers({ q: c.url.searchParams.get("q") ?? undefined, limit: int(c.url.searchParams.get("limit"), 25), offset: int(c.url.searchParams.get("offset"), 0) })));
  add("POST", "/api/v1/admin/users/:id/status", "user", (c) => {
    const b = parse(S.userStatus, c.body);
    p.setUserStatus(admin(c, "platform.users.manage") as Actor & { kind: "user" }, c.params[0]!, b.status, b.reason);
    return { ok: true };
  });
  add("POST", "/api/v1/admin/users/:id/platform-role", "user", (c) => {
    const b = parse(S.platformRole, c.body);
    p.setPlatformRole(admin(c, "platform.admins.manage") as Actor & { kind: "user" }, c.params[0]!, b.role, b.reason);
    return { ok: true };
  });
  add("GET", "/api/v1/admin/plans", "user", (c) => (admin(c, "platform.organizations.read"), p.listPlans()));
  add("PATCH", "/api/v1/admin/plans/:id", "user", (c) => p.updatePlan(admin(c, "platform.plans.manage"), c.params[0]!, parse(S.plan, c.body)));
  add("GET", "/api/v1/admin/assessments", "user", (c) => (admin(c, "platform.assessments.read"), p.listAssessments({ orgId: c.url.searchParams.get("orgId") ?? undefined, status: c.url.searchParams.get("status") ?? undefined, limit: int(c.url.searchParams.get("limit"), 25), offset: int(c.url.searchParams.get("offset"), 0) })));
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
  add("GET", "/api/v1/orgs/:orgId/audit", "user", (c) => (org(c, "audit.read"), p.listAudit({ orgId: c.params[0]!, before: int(c.url.searchParams.get("before"), 0) || undefined, limit: int(c.url.searchParams.get("limit"), 50) })));

  // ---------- extension (installation token) ----------
  add("GET", "/api/v1/extension/policy", "installation", (c) => p.extensionPolicy(inst(c), c.url.searchParams.get("version") ?? undefined));
  add("POST", "/api/v1/extension/assessments", "installation", (c) => p.startAssessment(inst(c), parse(S.start, c.body)));
  add("POST", "/api/v1/extension/assessments/:id/events", "installation", (c) => p.recordEvent(inst(c), c.params[0]!, parse(S.event, c.body)));
  add("POST", "/api/v1/extension/assessments/:id/finish", "installation", (c) => p.finishAssessment(inst(c), c.params[0]!, parse(S.finish, c.body)));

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
      const isExtension = path.startsWith("/api/v1/extension/");
      const origin = req.headers.origin;
      if (isExtension && origin !== undefined) {
        if (!deps.isAllowedExtensionOrigin(origin)) throw new PortalError(403, "origin_not_allowed", "origin not allowed");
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
          if (tooManyAttempts(key, Date.now())) throw new PortalError(429, "too_many_attempts", "too many sign-in attempts; wait 15 minutes");
          try {
            session = p.login(b.email, b.password);
          } catch (e) {
            attempts.get(key)!.push(Date.now());
            throw e;
          }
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
        ctx.user = p.sessionUser(readCookie(req, SESSION_COOKIE));
        if (!ctx.user) throw new PortalError(401, "not_signed_in", "sign in to continue");
        if (req.method !== "GET") csrf(req, expectedOrigin(req));
      } else if (route.auth === "installation") {
        const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? "");
        ctx.installation = p.installationByToken(m?.[1]);
        if (!ctx.installation) throw new PortalError(401, "invalid_installation", "unknown or revoked installation token");
      }
      if (req.method !== "GET") ctx.body = await deps.readJson(req);
      p.correlationId = correlationId;
      const out = route.handler(ctx);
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
    "Cache-Control": file === "index.html" ? "no-store" : "no-cache",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    ...SECURITY_HEADERS,
  });
  res.end(method === "HEAD" ? undefined : body);
  return 200;
}
