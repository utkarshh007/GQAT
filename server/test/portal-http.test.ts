// Operations portal over HTTP: cookies, CSRF, sign-in throttling, tenant isolation, the extension token flow and the
// web app's security headers.
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { RuleBrain } from "../src/brain.ts";
import { loadConfig } from "../src/config.ts";
import { Store } from "../src/store.ts";
import { type Actor, Portal } from "../src/portal/portal.ts";
import { createApp } from "../src/server.ts";

let url = "";
let close: () => Promise<void>;
let portal: Portal;
let orgA = "";
let orgB = "";
let projectA = "";
let instToken = "";

before(async () => {
  const config = { ...loadConfig({}), databasePath: ":memory:" };
  const store = new Store(":memory:");
  portal = new Portal(store.db);
  const server = createApp({ config, store, brain: new RuleBrain(), log: () => {}, portal });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  close = () => new Promise<void>((r) => (server.closeAllConnections(), server.close(() => (store.close(), r()))));
  const admin = portal.createUser({ email: "root@sn.test", name: "Root", password: "root-pass-12345", platformRole: "super_admin" });
  const A: Actor = { kind: "user", user: admin };
  const a = portal.createOrganization(A, { name: "Alpha", ownerEmail: "owner@alpha.test", planId: "plan_professional" });
  const b = portal.createOrganization(A, { name: "Beta", ownerEmail: "owner@beta.test", planId: "plan_starter" });
  orgA = a.org.id;
  orgB = b.org.id;
  const ownerA = portal.acceptInvitation(a.invitation.token, { name: "Ann", password: "alpha-pass-1234" });
  portal.acceptInvitation(b.invitation.token, { name: "Bob", password: "beta-pass-12345" });
  const oa = portal.requireOrg(ownerA, orgA, "projects.manage", true).actor;
  projectA = portal.createProject(oa, orgA, { name: "Web", environment: "staging" }).id;
  portal.addScope(oa, orgA, projectA, { origin: "https://staging.alpha.test", reason: "QA" });
  instToken = portal.createInstallation(oa, orgA, "Chrome").token;
});
after(() => close());

async function signIn(email: string, password: string): Promise<string> {
  const r = await fetch(`${url}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json", "X-SN-CSRF": "1" }, body: JSON.stringify({ email, password }) });
  assert.equal(r.status, 200);
  return r.headers.get("set-cookie")!.split(";")[0]!;
}

const api = (cookie: string, path: string, init: RequestInit = {}) =>
  fetch(`${url}${path}`, { ...init, headers: { cookie, ...(init.body ? { "Content-Type": "application/json", "X-SN-CSRF": "1" } : {}), ...(init.headers as Record<string, string>) } });

test("sign-in sets an HttpOnly, SameSite=Strict session cookie and /auth/me answers", async () => {
  const r = await fetch(`${url}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json", "X-SN-CSRF": "1" }, body: JSON.stringify({ email: "owner@alpha.test", password: "alpha-pass-1234" }) });
  const c = r.headers.get("set-cookie")!;
  assert.match(c, /sn_session=sns_/);
  assert.match(c, /HttpOnly/);
  assert.match(c, /SameSite=Strict/);
  const me = await (await api(c.split(";")[0]!, "/api/v1/auth/me")).json() as any;
  assert.equal(me.organizations[0].name, "Alpha");
  assert.equal(me.platform, null);
});

test("unauthenticated, CSRF-less and cross-origin requests are refused", async () => {
  assert.equal((await fetch(`${url}/api/v1/auth/me`)).status, 401);
  const cookie = await signIn("owner@alpha.test", "alpha-pass-1234");
  const body = JSON.stringify({ name: "X", environment: "qa" });
  assert.equal((await fetch(`${url}/api/v1/orgs/${orgA}/projects`, { method: "POST", headers: { cookie, "Content-Type": "application/json" }, body })).status, 403, "no CSRF header");
  assert.equal((await fetch(`${url}/api/v1/orgs/${orgA}/projects`, { method: "POST", headers: { cookie, "Content-Type": "application/json", "X-SN-CSRF": "1", Origin: "https://evil.test" }, body })).status, 403, "foreign origin");
  assert.equal((await api(cookie, `/api/v1/orgs/${orgA}/projects`, { method: "POST", body })).status, 200);
});

test("a tenant cannot read or change another organization through the API", async () => {
  const cookie = await signIn("owner@beta.test", "beta-pass-12345");
  for (const path of [`/api/v1/orgs/${orgA}/overview`, `/api/v1/orgs/${orgA}/projects`, `/api/v1/orgs/${orgA}/usage`, `/api/v1/orgs/${orgA}/audit`]) {
    const r = await api(cookie, path);
    assert.equal(r.status, 404, path);
  }
  const w = await api(cookie, `/api/v1/orgs/${orgA}/projects/${projectA}/scopes`, { method: "POST", body: JSON.stringify({ origin: "https://x.test", reason: "x" }) });
  assert.equal(w.status, 404);
  assert.equal((await api(cookie, "/api/v1/admin/organizations")).status, 403, "customers have no platform access");
  const own = await (await api(cookie, `/api/v1/orgs/${orgB}/overview`)).json() as any;
  assert.equal(own.organization.name, "Beta");
});

test("platform admins see the dashboard; every response carries a correlation id", async () => {
  const cookie = await signIn("root@sn.test", "root-pass-12345");
  const r = await api(cookie, "/api/v1/admin/overview");
  assert.equal(r.status, 200);
  assert.match(r.headers.get("x-correlation-id") ?? "", /^[0-9a-f-]{36}$/);
  const o = await r.json() as any;
  assert.equal(o.metrics.organizations, 2);
  const orgs = await (await api(cookie, "/api/v1/admin/organizations?q=Alp")).json() as any;
  assert.equal(orgs.total, 1);
});

test("a fourth wrong password is refused: three attempts, then the address is throttled", async () => {
  const statuses: number[] = [];
  for (let i = 0; i < 5; i++) {
    const r = await fetch(`${url}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json", "X-SN-CSRF": "1" }, body: JSON.stringify({ email: "victim@alpha.test", password: "wrong-password-1" }) });
    statuses.push(r.status);
  }
  assert.deepEqual(statuses, [401, 401, 401, 429, 429], "three wrong passwords are answered, the fourth and later are throttled");
  // The throttle is on the email and address together, so it does not lock out anyone else.
  const other = await fetch(`${url}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json", "X-SN-CSRF": "1" }, body: JSON.stringify({ email: "owner@beta.test", password: "beta-pass-12345" }) });
  assert.equal(other.status, 200);
});

test("the extension flow: policy, start, progress, finish; bad tokens and bad origins are refused", async () => {
  const auth = { Authorization: `Bearer ${instToken}`, "Content-Type": "application/json" };
  assert.equal((await fetch(`${url}/api/v1/extension/policy`, { headers: { Authorization: "Bearer sni_inst_nope" } })).status, 401);
  assert.equal((await fetch(`${url}/api/v1/extension/policy`, { headers: { ...auth, Origin: "https://evil.test" } })).status, 403);
  const policy = await (await fetch(`${url}/api/v1/extension/policy?version=1.2.0`, { headers: auth })).json() as any;
  assert.equal(policy.canStart, true);
  assert.equal(policy.projects[0].scopes[0].origin, "https://staging.alpha.test");
  const start = await fetch(`${url}/api/v1/extension/assessments`, { method: "POST", headers: auth, body: JSON.stringify({ projectId: projectA, targetUrl: "https://staging.alpha.test/", modules: ["explore", "audit"], safety: "safe", startKey: "http-start-0001", extensionVersion: "1.2.0" }) });
  assert.equal(start.status, 200);
  const a = await start.json() as any;
  const ev = await (await fetch(`${url}/api/v1/extension/assessments/${a.id}/events`, { method: "POST", headers: auth, body: JSON.stringify({ idempotencyKey: "p1", type: "page", data: { url: "https://elsewhere.test/" } }) })).json() as any;
  assert.equal(ev.continue, false);
  const fin = await (await fetch(`${url}/api/v1/extension/assessments/${a.id}/finish`, { method: "POST", headers: auth, body: JSON.stringify({ status: "completed", pages: 3, findings: { major: 2 } }) })).json() as any;
  assert.equal(fin.status, "completed");
  assert.equal(fin.findings.major, 2);
  const refused = await fetch(`${url}/api/v1/extension/assessments`, { method: "POST", headers: auth, body: JSON.stringify({ projectId: projectA, targetUrl: "https://not-ours.test/", modules: ["explore"], safety: "safe", startKey: "http-start-0002" }) });
  assert.equal(refused.status, 403);
  assert.equal(((await refused.json()) as any).error.code, "target_not_authorized");
});

test("the web app is served with a strict Content-Security-Policy; the old /v1 API still works", async () => {
  const r = await fetch(`${url}/portal`);
  assert.equal(r.status, 200);
  assert.match(r.headers.get("content-security-policy") ?? "", /script-src 'self'/);
  assert.equal(r.headers.get("x-frame-options"), "DENY");
  assert.equal((await fetch(`${url}/health`)).status, 200);
  assert.equal((await fetch(`${url}/v1/decide`, { method: "POST" })).status, 401, "the AI brain needs a signed-in account");
});

test("admin endpoints authorize before they validate: an unauthorized caller cannot probe the schema", async () => {
  // A customer with no platform role. Whatever the body looks like, the answer must be the same 403: a caller who
  // may not do this learns nothing about which fields or enum values the endpoint expects.
  const cookie = await signIn("owner@beta.test", "beta-pass-12345");
  const target = portal.createUser({ email: "probe@sn.test", name: "Probe", password: "probe-pass-12345" });
  const cases: [string, unknown][] = [
    [`/api/v1/admin/users/${target.id}/platform-role`, { role: "super_admin", reason: "valid body" }],
    [`/api/v1/admin/users/${target.id}/platform-role`, { role: "not-a-role" }],
    [`/api/v1/admin/users/${target.id}/platform-role`, {}],
    [`/api/v1/admin/users/${target.id}/status`, { status: "disabled", reason: "valid body" }],
    [`/api/v1/admin/users/${target.id}/status`, { status: "banana" }],
    [`/api/v1/admin/organizations/${orgA}/status`, { status: "suspended", reason: "valid body" }],
    [`/api/v1/admin/organizations/${orgA}/status`, { status: 42 }],
    [`/api/v1/admin/organizations/${orgA}/change-plan`, { planId: "plan_starter" }],
    [`/api/v1/admin/organizations/${orgA}/change-plan`, { nope: true }],
    ["/api/v1/admin/plans", { name: "Probe plan" }],
    ["/api/v1/admin/plans", { name: 123 }],
  ];
  for (const [path, body] of cases) {
    const r = await api(cookie, path, { method: "POST", body: JSON.stringify(body) });
    assert.equal(r.status, 403, `${path} with ${JSON.stringify(body)} answered ${r.status}, leaking whether the body was valid`);
  }
  // The organization was not suspended by any of the attempts above.
  assert.equal(portal.organization(orgA).status, "active");
});
