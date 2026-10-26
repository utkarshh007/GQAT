// Self-serve flows over HTTP, as the extension and the checkout page make them.
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { RuleBrain } from "../src/brain.ts";
import { loadConfig } from "../src/config.ts";
import { LicenceStore } from "../src/licences.ts";
import { DevProvider } from "../src/portal/payments.ts";
import { Portal } from "../src/portal/portal.ts";
import { createApp } from "../src/server.ts";

const EXT = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
let url = "";
let close: () => Promise<void>;

before(async () => {
  const config = { ...loadConfig({}), databasePath: ":memory:" };
  const store = new LicenceStore(":memory:");
  const portal = new Portal(store.db, { payments: new DevProvider() });
  const server = createApp({ config, store, brain: new RuleBrain(), log: () => {}, portal });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  close = () => new Promise<void>((r) => (server.closeAllConnections(), server.close(() => (store.close(), r()))));
});
after(() => close());

const post = (path: string, body: unknown, headers: Record<string, string> = {}) => fetch(`${url}${path}`, { method: "POST", headers: { "Content-Type": "application/json", Origin: EXT, ...headers }, body: JSON.stringify(body) });

test("the extension signs up, scans once, is blocked, buys a plan and scans again", async () => {
  const pre = await fetch(`${url}/api/v1/account`, { method: "OPTIONS", headers: { Origin: EXT, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization" } });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get("access-control-allow-origin"), EXT);
  const plans = (await (await fetch(`${url}/api/v1/plans`)).json()) as any[];
  assert.deepEqual(plans.map((p) => [p.name, p.price, p.validityDays, p.scanQuota]), [["Free", 0, 3650, 1], ["Weekly", 59900, 7, 25], ["Monthly", 159900, 30, 100], ["Yearly", 999900, 365, 1000]]);

  const reg = await post("/api/v1/auth/register", { name: "Asha", email: "asha@example.com", password: "asha-pass-2026", client: "extension" });
  assert.equal(reg.status, 200);
  const { token, account } = (await reg.json()) as any;
  assert.match(token, /^sne_/);
  assert.equal(reg.headers.get("set-cookie"), null, "the extension gets a bearer token, not a cookie");
  assert.equal(account.scans.remaining, 1);
  const auth = { Authorization: `Bearer ${token}` };

  const s1 = await post("/api/v1/account/scans", { targetUrl: "https://asha-shop.example/", modules: ["explore", "audit"], safety: "safe", startKey: "http-scan-0001", authorizationConfirmed: true }, auth);
  assert.equal(s1.status, 200);
  const scan = (await s1.json()) as any;
  const fin = await post(`/api/v1/account/scans/${scan.id}/finish`, { status: "completed", pages: 4, findings: { major: 1 } }, auth);
  assert.equal(fin.status, 200);
  const s2 = await post("/api/v1/account/scans", { targetUrl: "https://asha-shop.example/", modules: ["explore"], safety: "safe", startKey: "http-scan-0002", authorizationConfirmed: true }, auth);
  assert.equal(s2.status, 402);
  assert.equal(((await s2.json()) as any).error.code, "quota_exhausted");

  const co = (await (await post("/api/v1/account/checkout", { planId: "plan_monthly" }, auth)).json()) as any;
  assert.match(co.checkoutPath, /^\/portal\/checkout\.html#pay_/);
  const [paymentId, ctoken] = co.checkoutPath.split("#")[1].split(".");
  const sess = (await (await post("/api/v1/checkout/session", { paymentId, token: ctoken })).json()) as any;
  assert.equal(sess.amount, 159900);
  const paid = (await (await post("/api/v1/checkout/dev-complete", { paymentId, token: ctoken, outcome: "paid" })).json()) as any;
  assert.equal(paid.status, "paid");
  const acc = (await (await fetch(`${url}/api/v1/account`, { headers: { ...auth, Origin: EXT } })).json()) as any;
  assert.equal(acc.plan.name, "Monthly");
  assert.equal(acc.scans.remaining, 100);
  const s3 = await post("/api/v1/account/scans", { targetUrl: "https://asha-shop.example/", modules: ["explore"], safety: "safe", startKey: "http-scan-0003" }, auth);
  assert.equal(s3.status, 200, "the site is already authorized; a new scan starts");
  const pays = (await (await fetch(`${url}/api/v1/account/payments`, { headers: auth })).json()) as any;
  assert.equal(pays.items[0].status, "paid");
});

test("bad tokens, foreign webhooks and the checkout page", async () => {
  assert.equal((await fetch(`${url}/api/v1/account`, { headers: { Authorization: "Bearer sne_forged" } })).status, 401);
  const wh = await fetch(`${url}/api/v1/billing/webhooks/razorpay`, { method: "POST", headers: { "Content-Type": "application/json", "X-Razorpay-Signature": "00" }, body: JSON.stringify({ event: "payment.captured" }) });
  assert.equal(wh.status, 400, "no Razorpay configured, and the signature is wrong anyway");
  const page = await fetch(`${url}/portal/checkout.html`);
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-security-policy") ?? "", /script-src 'self' https:\/\/checkout\.razorpay\.com/);
  const dup = await post("/api/v1/auth/register", { name: "Asha2", email: "ASHA@example.com", password: "asha-pass-2027", client: "extension" });
  assert.equal(dup.status, 409);
  const portalSignup = await post("/api/v1/auth/register", { name: "P", email: "p@example.com", password: "p-pass-2026-ok", client: "portal" });
  assert.equal(portalSignup.status, 403, "portal sign-up needs the CSRF header and the portal's own origin");
});

test("only platform roles with subscriptions.manage can change or adjust a customer's plan", async () => {
  const reg = (await (await post("/api/v1/auth/register", { name: "Plan Target", email: "target@example.com", password: "target-pass-2026", client: "extension" })).json()) as any;
  const org = reg.account.workspace.id;
  const body = JSON.stringify({ planId: "plan_yearly", reason: "test" });
  // The customer themself cannot use the admin endpoints.
  const self = await fetch(`${url}/api/v1/admin/organizations/${org}/change-plan`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${reg.token}` }, body });
  assert.equal(self.status, 403);
  const adj = await fetch(`${url}/api/v1/admin/organizations/${org}/adjust-plan`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${reg.token}` }, body: JSON.stringify({ scansDelta: 1000, reason: "free scans please" }) });
  assert.equal(adj.status, 403);
});
