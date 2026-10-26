// Operations portal business rules, against an in-memory database with a controllable clock.
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { type Actor, Portal, PortalError, type User } from "../src/portal/portal.ts";
import { hashPassword, normalizeOrigin, originAuthorized, passwordProblem, verifyPassword } from "../src/portal/security.ts";

const DAY = 86_400_000;

function setup(opts: { plan?: string } = {}) {
  let t = Date.parse("2026-10-05T10:00:00Z");
  const clock = { now: () => new Date(t), advance: (ms: number) => (t += ms) };
  const db = new DatabaseSync(":memory:");
  const p = new Portal(db, { now: clock.now });
  const admin = p.createUser({ email: "admin@sn.test", name: "Admin", password: "admin-pass-1234", platformRole: "super_admin" });
  const A: Actor = { kind: "user", user: admin };
  const { org, invitation } = p.createOrganization(A, { name: "Acme", ownerEmail: "owner@acme.test", planId: opts.plan ?? "plan_professional" });
  const owner = p.acceptInvitation(invitation.token, { name: "Owner", password: "owner-pass-1234" });
  const ownerActor = p.requireOrg(owner, org.id, "members.invite", true).actor;
  const project = p.createProject(ownerActor, org.id, { name: "Shop", environment: "staging" });
  p.addScope(ownerActor, org.id, project.id, { origin: "https://staging.acme.test", reason: "QA environment" });
  const instToken = p.createInstallation(ownerActor, org.id, "QA laptop").token;
  const inst = p.installationByToken(instToken)!;
  let k = 0;
  const start = (extra: Partial<Parameters<Portal["startAssessment"]>[1]> = {}) =>
    p.startAssessment(inst, { projectId: project.id, targetUrl: "https://staging.acme.test/", modules: ["explore"], safety: "safe", startKey: `start-key-${++k}`, ...extra });
  const member = (email: string, role: "admin" | "lead" | "tester" | "viewer"): User => {
    const inv = p.createInvitation(ownerActor, org.id, email, role);
    return p.acceptInvitation(inv.token, { name: email, password: "member-pass-1234" });
  };
  return { p, db, clock, admin, A, org, owner, ownerActor, project, inst, instToken, start, member };
}

const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    if (e instanceof PortalError) return e.code;
    throw e;
  }
  return "no error";
};

test("passwords are scrypt-hashed and verified; the policy refuses weak ones", () => {
  const h = hashPassword("correct horse 42");
  assert.match(h, /^scrypt\$/);
  assert.ok(verifyPassword("correct horse 42", h));
  assert.ok(!verifyPassword("correct horse 43", h));
  assert.ok(passwordProblem("short1"));
  assert.ok(passwordProblem("onlyletterslong"));
  assert.equal(passwordProblem("letters and 123"), null);
});

test("origins are normalized strictly; subdomains match only with the explicit flag", () => {
  assert.equal(normalizeOrigin("https://Staging.Acme.test:443"), "https://staging.acme.test");
  assert.equal(normalizeOrigin("http://localhost:4517"), "http://localhost:4517");
  for (const bad of ["https://*.acme.test", "https://acme.test/path", "ftp://acme.test", "https://u:p@acme.test", "acme.test", "https://acme.test?x=1"]) assert.equal(normalizeOrigin(bad), null, bad);
  const rules = [{ origin: "https://acme.test", includeSubdomains: false }];
  assert.ok(originAuthorized("https://acme.test/a?b", rules));
  assert.ok(!originAuthorized("https://app.acme.test/", rules));
  assert.ok(!originAuthorized("https://evilacme.test/", [{ origin: "https://acme.test", includeSubdomains: true }]));
  assert.ok(originAuthorized("https://app.acme.test/", [{ origin: "https://acme.test", includeSubdomains: true }]));
  assert.ok(!originAuthorized("http://acme.test/", rules), "scheme must match");
  assert.ok(!originAuthorized("https://acme.test:8443/", rules), "port must match");
});

test("invitations are single-use and expire", () => {
  const { p, ownerActor, org, clock } = setup();
  const inv = p.createInvitation(ownerActor, org.id, "new@acme.test", "tester");
  p.acceptInvitation(inv.token, { name: "New", password: "new-pass-12345" });
  assert.equal(code(() => p.acceptInvitation(inv.token, { name: "New", password: "new-pass-12345" })), "invitation_invalid");
  const late = p.createInvitation(ownerActor, org.id, "late@acme.test", "viewer");
  clock.advance(8 * DAY);
  assert.equal(code(() => p.acceptInvitation(late.token, { name: "Late", password: "late-pass-12345" })), "invitation_invalid");
  const revoked = p.createInvitation(ownerActor, org.id, "rev@acme.test", "viewer");
  p.revokeInvitation(ownerActor, org.id, revoked.id);
  assert.equal(code(() => p.acceptInvitation(revoked.token, { name: "Rev", password: "rev-pass-123456" })), "invitation_invalid");
});

test("tenants are isolated: another organization looks like it does not exist", () => {
  const a = setup();
  const { org: orgB } = a.p.createOrganization(a.A, { name: "Beta", ownerEmail: "owner@beta.test", planId: "plan_starter" });
  assert.equal(code(() => a.p.requireOrg(a.owner, orgB.id, "organizations.read")), "not_found");
  // Projects of another org cannot be reached through your own org id either.
  const { org: orgC, invitation } = a.p.createOrganization(a.A, { name: "Gamma", ownerEmail: "g@g.test", planId: "plan_starter" });
  const g = a.p.acceptInvitation(invitation.token, { name: "G", password: "gamma-pass-1234" });
  const gp = a.p.createProject(a.p.requireOrg(g, orgC.id, "projects.manage", true).actor, orgC.id, { name: "G1", environment: "qa" });
  assert.equal(code(() => a.p.addScope(a.ownerActor, a.org.id, gp.id, { origin: "https://g.test", reason: "x" })), "not_found");
  // An installation of org A cannot start work on org C's project.
  assert.equal(code(() => a.p.startAssessment(a.inst, { projectId: gp.id, targetUrl: "https://g.test", modules: ["explore"], safety: "safe", startKey: "cross-tenant-1" })), "not_found");
});

test("permissions come from the matrix; nobody can raise their own role", () => {
  const s = setup();
  const viewer = s.member("viewer@acme.test", "viewer");
  assert.equal(code(() => s.p.requireOrg(viewer, s.org.id, "projects.manage")), "forbidden");
  assert.ok(s.p.requireOrg(viewer, s.org.id, "findings.read"));
  const adminUser = s.member("admin@acme.test", "admin");
  const adminActor = s.p.requireOrg(adminUser, s.org.id, "members.manage").actor as Actor & { kind: "user" };
  assert.equal(code(() => s.p.changeRole(adminActor, s.org.id, adminUser.id, "admin")), "forbidden", "own role");
  assert.equal(code(() => s.p.changeRole(adminActor, s.org.id, viewer.id, "admin")), "forbidden", "grant own rank");
  assert.equal(code(() => s.p.changeRole(adminActor, s.org.id, viewer.id, "owner")), "forbidden", "grant owner");
  assert.equal(code(() => s.p.createInvitation(adminActor, s.org.id, "x@acme.test", "admin")), "forbidden", "invite own rank");
  s.p.changeRole(adminActor, s.org.id, viewer.id, "tester");
  assert.equal(s.p.roleIn(viewer.id, s.org.id), "tester");
  assert.equal(code(() => s.p.requirePlatform(adminUser, "platform.organizations.read")), "forbidden", "org admin is not a platform admin");
  const sa = s.A as Actor & { kind: "user" };
  assert.equal(code(() => s.p.setPlatformRole(sa, s.admin.id, null, "x")), "forbidden", "own platform role");
});

test("removing a member revokes access but keeps the audit trail; the owner cannot be removed", () => {
  const s = setup();
  const t = s.member("t@acme.test", "tester");
  const oa = s.ownerActor as Actor & { kind: "user" };
  assert.equal(code(() => s.p.removeMember(oa, s.org.id, s.owner.id)), "forbidden");
  s.p.removeMember(oa, s.org.id, t.id);
  assert.equal(code(() => s.p.requireOrg(t, s.org.id, "organizations.read")), "not_found");
  const actions = s.p.listAudit({ orgId: s.org.id, limit: 200 }).map((e) => e.action);
  assert.ok(actions.includes("member.join") && actions.includes("member.remove"));
});

test("assessments: scope, modules, production safety and suspension are enforced at start", () => {
  const s = setup({ plan: "plan_starter" });
  assert.equal(s.start().status, "running");
  assert.equal(code(() => s.start({ targetUrl: "https://prod.acme.test/" })), "target_not_authorized");
  assert.equal(code(() => s.start({ modules: ["security"] })), "module_not_in_plan", "starter has no security module");
  const prod = s.p.createProject(s.ownerActor, s.org.id, { name: "Live", environment: "production" });
  s.p.addScope(s.ownerActor, s.org.id, prod.id, { origin: "https://acme.test", reason: "production smoke tests" });
  assert.equal(code(() => s.start({ projectId: prod.id, targetUrl: "https://acme.test/", safety: "full" })), "safety_not_allowed");
  s.p.setOrganizationStatus(s.A, s.org.id, "suspended", "unpaid invoice");
  assert.equal(code(() => s.start()), "organization_suspended");
  assert.equal(code(() => s.p.requireOrg(s.owner, s.org.id, "projects.manage", true)), "organization_suspended", "writes refused while suspended");
  assert.ok(s.p.listAssessments({ orgId: s.org.id }).items.length > 0, "existing records stay readable");
  s.p.setOrganizationStatus(s.A, s.org.id, "active", "paid");
  const blocked = s.p.listAssessments({ orgId: s.org.id, status: "blocked" }).total;
  assert.equal(blocked, 4, "refused starts are recorded as blocked");
  assert.equal(s.p.entitlements(s.org.id).assessments.used, 1, "blocked starts use no quota");
});

test("quota: the monthly limit blocks new starts, an audited override adds room, and the next month resets", () => {
  const s = setup();
  s.p.updatePlan(s.A, "plan_professional", { assessmentsPerMonth: 2, maxConcurrent: 10 });
  s.start();
  s.start();
  assert.equal(code(() => s.start()), "quota_exhausted");
  s.p.addQuotaOverride(s.A, s.org.id, { extraAssessments: 1, reason: "launch week", expiresAt: new Date(s.clock.now().getTime() + 3 * DAY).toISOString() });
  s.start();
  assert.equal(code(() => s.start()), "quota_exhausted");
  assert.ok(s.p.listAudit({ orgId: s.org.id, limit: 200 }).some((e) => e.action === "quota.override" && e.reason === "launch week"));
  s.clock.advance(30 * DAY); // November
  for (const a of s.p.listAssessments({ orgId: s.org.id, status: "running" }).items) s.p.finishAssessment(s.inst, a.id, { status: "completed", pages: 1 });
  assert.equal(s.start().status, "running", "a new period has a fresh quota");
});

test("concurrency limit: a second running assessment is refused until the first ends", () => {
  const s = setup();
  s.p.updatePlan(s.A, "plan_professional", { maxConcurrent: 1 });
  const a = s.start();
  assert.equal(code(() => s.start()), "concurrency_limit");
  s.p.finishAssessment(s.inst, a.id, { status: "completed", pages: 3 });
  assert.equal(s.start().status, "running");
});

test("retries are idempotent: same start key, duplicate events and repeated completion do not double-count", () => {
  const s = setup();
  const a = s.p.startAssessment(s.inst, { projectId: s.project.id, targetUrl: "https://staging.acme.test/", modules: ["explore"], safety: "safe", startKey: "same-key-0001" });
  const b = s.p.startAssessment(s.inst, { projectId: s.project.id, targetUrl: "https://staging.acme.test/", modules: ["explore"], safety: "safe", startKey: "same-key-0001" });
  assert.equal(a.id, b.id);
  assert.equal(s.p.recordEvent(s.inst, a.id, { idempotencyKey: "e1", type: "progress", data: { pages: 2, actions: 9 } }).accepted, true);
  assert.equal(s.p.recordEvent(s.inst, a.id, { idempotencyKey: "e1", type: "progress", data: { pages: 2, actions: 9 } }).accepted, false);
  s.p.finishAssessment(s.inst, a.id, { status: "completed", pages: 2, findings: { major: 1 } });
  s.p.finishAssessment(s.inst, a.id, { status: "completed", pages: 2, findings: { major: 1 } });
  const u = s.p.usage(s.org.id);
  assert.equal(u.entitlements.assessments.used, 1);
  const billed = u.byType.find((r) => r.type === "assessment.billed");
  assert.equal(Number(billed?.billable), 1, "billed once");
  assert.equal(s.p.recordUsage({ orgId: s.org.id, type: "x", quantity: 1, unit: "u", billable: true, key: `end:${a.id}` }), false, "ledger rejects a duplicate key");
});

test("lifecycle: only valid transitions; metering follows the documented policy", () => {
  const s = setup();
  const done = s.start();
  s.p.finishAssessment(s.inst, done.id, { status: "completed", pages: 4 });
  assert.equal(code(() => s.p.finishAssessment(s.inst, done.id, { status: "failed" })), "invalid_transition");
  assert.equal(code(() => s.p.recordEvent(s.inst, done.id, { idempotencyKey: "late", type: "log", data: {} })), "not_running");
  const early = s.start();
  s.p.finishAssessment(s.inst, early.id, { status: "failed", error: "could not open the page" });
  const partial = s.start();
  s.p.recordEvent(s.inst, partial.id, { idempotencyKey: "p", type: "progress", data: { pages: 2 } });
  s.p.finishAssessment(s.inst, partial.id, { status: "interrupted" });
  const ent = s.p.entitlements(s.org.id);
  assert.equal(ent.assessments.used, 2, "completed and interrupted-with-pages count; failed-before-any-page does not");
});

test("scope is re-checked during a run: out-of-scope pages and removed scopes tell the extension to stop", () => {
  const s = setup();
  const a = s.start();
  assert.deepEqual(s.p.recordEvent(s.inst, a.id, { idempotencyKey: "1", type: "page", data: { url: "https://staging.acme.test/cart" } }), { accepted: true, continue: true, reason: undefined });
  const off = s.p.recordEvent(s.inst, a.id, { idempotencyKey: "2", type: "page", data: { url: "https://evil.test/" } });
  assert.equal(off.continue, false);
  assert.equal(off.reason, "target_not_authorized");
  const scope = s.p.listProjects(s.org.id)[0]!.scopes[0]!;
  s.p.removeScope(s.ownerActor, s.org.id, s.project.id, scope.id, "environment retired");
  assert.equal(s.p.recordEvent(s.inst, a.id, { idempotencyKey: "3", type: "page", data: { url: "https://staging.acme.test/" } }).continue, false);
});

test("subscription expiry: grace period still allows starts, then starts are blocked; history stays", () => {
  const s = setup();
  const first = s.start();
  s.p.finishAssessment(s.inst, first.id, { status: "completed", pages: 1 });
  s.clock.advance(31 * DAY);
  assert.equal(s.p.subscription(s.org.id)!.effectiveStatus, "grace");
  const g = s.start();
  s.p.finishAssessment(s.inst, g.id, { status: "completed", pages: 1 });
  s.clock.advance(8 * DAY);
  assert.equal(s.p.subscription(s.org.id)!.effectiveStatus, "expired");
  assert.equal(code(() => s.start()), "subscription_inactive");
  assert.equal(s.p.listAssessments({ orgId: s.org.id, status: "completed" }).total, 2, "reports are kept");
  s.p.setSubscription(s.A, s.org.id, { status: "active", periodEnd: new Date(s.clock.now().getTime() + 30 * DAY).toISOString(), reason: "renewed by invoice 1042" });
  assert.equal(s.start().status, "running");
});

test("revoked installations and stale assessments", () => {
  const s = setup();
  const a = s.start();
  s.clock.advance(3 * 60 * 60_000);
  assert.equal(s.p.expireStaleAssessments(), 1);
  assert.equal(s.p.listAssessments({ orgId: s.org.id }).items[0]!.status, "interrupted");
  s.p.revokeInstallation(s.ownerActor, s.org.id, s.inst.id, "laptop lost");
  assert.equal(s.p.installationByToken(s.instToken), null, "the revoked token no longer authenticates");
  assert.equal(a.status, "running");
});

test("the audit trail and usage ledger are append-only, and sensitive actions are recorded", () => {
  const s = setup();
  s.p.updatePlan(s.A, "plan_starter", { assessmentsPerMonth: 25 });
  const run = s.start();
  s.p.finishAssessment(s.inst, run.id, { status: "completed", pages: 1 });
  s.p.setOrganizationStatus(s.A, s.org.id, "suspended", "test");
  assert.throws(() => s.db.exec("UPDATE usage_events SET quantity = 99"), /append-only/);
  assert.throws(() => s.db.exec("UPDATE audit_events SET action = 'x'"), /append-only/);
  assert.throws(() => s.db.exec("DELETE FROM audit_events"), /append-only/);
  assert.throws(() => s.db.exec("DELETE FROM usage_events"), /append-only/);
  const actions = new Set(s.p.listAudit({ limit: 200 }).map((e) => e.action));
  for (const a of ["organization.create", "member.invite", "member.join", "project.create", "scope.add", "installation.register", "plan.update", "organization.suspend"]) assert.ok(actions.has(a), a);
  const planEvent = s.p.listAudit({ action: "plan.update" })[0]!;
  assert.equal(planEvent.details.before.assessmentsPerMonth, 20);
  assert.equal(planEvent.details.after.assessmentsPerMonth, 25);
  assert.equal(planEvent.details.after.version, 2);
});

test("sign-in: generic error, disabled accounts refused, sessions expire when idle and are revoked on disable", () => {
  const s = setup();
  assert.equal(code(() => s.p.login("owner@acme.test", "wrong-password-1")), "invalid_credentials");
  assert.equal(code(() => s.p.login("nobody@acme.test", "wrong-password-1")), "invalid_credentials");
  const { token } = s.p.login("owner@acme.test", "owner-pass-1234");
  assert.equal(s.p.sessionUser(token)?.email, "owner@acme.test");
  s.clock.advance(13 * 60 * 60_000);
  assert.equal(s.p.sessionUser(token), null, "idle timeout");
  const again = s.p.login("owner@acme.test", "owner-pass-1234").token;
  s.p.setUserStatus(s.A as Actor & { kind: "user" }, s.owner.id, "disabled", "left the company");
  assert.equal(s.p.sessionUser(again), null);
  assert.equal(code(() => s.p.login("owner@acme.test", "owner-pass-1234")), "invalid_credentials");
});

test("dashboard numbers are computed from the records", () => {
  const s = setup();
  const a = s.start();
  s.p.finishAssessment(s.inst, a.id, { status: "completed", pages: 5, findings: { critical: 1, minor: 2 } });
  s.start();
  try {
    s.start({ targetUrl: "https://nope.test/" });
  } catch {
    /* blocked */
  }
  const o = s.p.platformOverview();
  assert.equal(o.metrics.organizations, 1);
  assert.equal(o.metrics.users, 2);
  assert.equal(o.metrics.runningAssessments, 1);
  assert.equal(o.metrics.completedAssessments, 1);
  assert.equal(o.metrics.blockedStarts, 1);
  assert.equal(o.metrics.assessmentsThisPeriod, 2);
  assert.equal(Number(o.charts.findingsBySeverity.critical), 1);
  assert.equal(o.metrics.installations, 1);
  for (const k of Object.keys(o.metrics)) assert.ok((o.definitions as Record<string, string>)[k], `definition for ${k}`);
});

test("plan limits are validated and seats include pending invitations", () => {
  const s = setup();
  assert.equal(code(() => s.p.updatePlan(s.A, "plan_starter", { maxConcurrent: 0 })), "invalid_request");
  assert.equal(code(() => s.p.updatePlan(s.A, "plan_starter", { modules: ["nope" as never] })), "invalid_request");
  s.p.updatePlan(s.A, "plan_professional", { maxUsers: 2 });
  s.p.createInvitation(s.ownerActor, s.org.id, "one@acme.test", "viewer");
  assert.equal(code(() => s.p.createInvitation(s.ownerActor, s.org.id, "two@acme.test", "viewer")), "seat_limit");
});

test("quota race: simultaneous starts from separate connections never exceed the hard limit", async () => {
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { Worker } = await import("node:worker_threads");
  const dir = mkdtempSync(join(tmpdir(), "sn-race-"));
  const path = join(dir, "race.db");
  const db = new DatabaseSync(path);
  db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 10000");
  const p = new Portal(db);
  const admin = p.createUser({ email: "a@sn.test", name: "A", password: "admin-pass-1234", platformRole: "super_admin" });
  const A: Actor = { kind: "user", user: admin };
  const { org, invitation } = p.createOrganization(A, { name: "Race", ownerEmail: "o@race.test", planId: "plan_professional" });
  const owner = p.acceptInvitation(invitation.token, { name: "O", password: "owner-pass-1234" });
  const oa = p.requireOrg(owner, org.id, "projects.manage", true).actor;
  const project = p.createProject(oa, org.id, { name: "P", environment: "staging" });
  p.addScope(oa, org.id, project.id, { origin: "https://staging.acme.test", reason: "race" });
  p.updatePlan(A, "plan_professional", { assessmentsPerMonth: 7, maxConcurrent: 1000 });
  const token = p.createInstallation(oa, org.id, "racer").token;
  const workers = 6;
  const results = await Promise.all(
    Array.from({ length: workers }, (_, id) => new Promise<{ ok: number; refused: Record<string, number> }>((resolve, reject) => {
      const w = new Worker(new URL("./fixtures/start-worker.ts", import.meta.url), { workerData: { path, token, projectId: project.id, tries: 5, id } });
      w.once("message", resolve);
      w.once("error", reject);
    })),
  );
  const ok = results.reduce((a, r) => a + r.ok, 0);
  const exhausted = results.reduce((a, r) => a + (r.refused.quota_exhausted ?? 0), 0);
  assert.equal(ok, 7, `exactly the quota succeeded (${JSON.stringify(results)})`);
  assert.equal(ok + exhausted, workers * 5, "every other start was refused for quota, nothing else");
  assert.equal(p.entitlements(org.id).assessments.used, 7);
  db.close();
  rmSync(dir, { recursive: true, force: true });
});
