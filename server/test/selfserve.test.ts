// Self-serve accounts: sign-up from the extension, the free scan, term plans, purchases (dev and Razorpay
// verification), renewals, webhooks, admin tools and password resets.
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { DevProvider, RazorpayProvider } from "../src/portal/payments.ts";
import { type Actor, Portal, PortalError } from "../src/portal/portal.ts";
import { isRestrictedHost } from "../src/portal/security.ts";

const DAY = 86_400_000;

function setup(opts: { payments?: "dev" | "razorpay" | "none"; allowPrivate?: boolean } = {}) {
  let t = Date.parse("2026-10-05T10:00:00Z");
  const clock = { now: () => new Date(t), advance: (ms: number) => (t += ms) };
  const db = new DatabaseSync(":memory:");
  const dev = new DevProvider();
  const rzp = new RazorpayProvider("rzp_test_key", "rzp_secret", "whsec", (async () => new Response(JSON.stringify({ id: `order_${Math.random().toString(36).slice(2, 10)}` }), { status: 200 })) as typeof fetch);
  const payments = opts.payments === "none" ? null : opts.payments === "razorpay" ? rzp : dev;
  const p = new Portal(db, { now: clock.now, payments, allowPrivateTargets: opts.allowPrivate });
  const admin = p.createUser({ email: "admin@sn.test", name: "Admin", password: "admin-pass-1234", platformRole: "super_admin" });
  const A: Actor = { kind: "user", user: admin };
  const user = p.register({ name: "Riya", email: "Riya@Example.com", password: "riya-pass-2026", source: "extension" });
  let k = 0;
  const scan = (extra: Partial<Parameters<Portal["startUserScan"]>[1]> = {}) => p.startUserScan(user, { targetUrl: "https://shop.example.com/", modules: ["explore"], safety: "safe", startKey: `scan-key-${++k}`, authorizationConfirmed: true, ...extra });
  const finish = (id: string, pages = 3) => p.finishAssessment(p.userScanInstallation(user, id), id, { status: "completed", pages });
  const buy = (planId: string) => p.createCheckout(user, { planId }).then((c) => {
    const [paymentId, token] = c.checkoutPath.split("#")[1]!.split(".") as [string, string];
    return { paymentId, token };
  });
  return { p, db, clock, A, admin, user, scan, finish, buy, dev, rzp };
}

const code = async (fn: () => unknown): Promise<string> => {
  try {
    await fn();
  } catch (e) {
    if (e instanceof PortalError) return e.code;
    throw e;
  }
  return "no error";
};

test("sign-up creates the user, a personal workspace on the Free plan with 1 scan, and nothing on failure", async () => {
  const s = setup();
  const acc = s.p.account(s.user);
  assert.equal(acc.user.email, "riya@example.com", "email normalized");
  assert.equal(acc.workspace!.personal, true);
  assert.equal(acc.plan!.name, "Free");
  assert.deepEqual([acc.scans!.total, acc.scans!.used, acc.scans!.remaining], [1, 0, 1]);
  assert.equal(acc.canScan, true);
  assert.equal(await code(() => s.p.register({ name: "Dup", email: "RIYA@example.com", password: "another-pass-1", source: "portal" })), "email_taken");
  const before = Number((s.db.prepare("SELECT COUNT(*) AS n FROM organizations").get() as { n: number }).n);
  assert.equal(await code(() => s.p.register({ name: "Weak", email: "weak@example.com", password: "short", source: "extension" })), "invalid_request");
  assert.equal(Number((s.db.prepare("SELECT COUNT(*) AS n FROM organizations").get() as { n: number }).n), before, "no partial account");
  assert.ok(s.p.listAudit({ action: "account.register" }).length === 1);
});

test("the free plan allows exactly one scan; refusals and retries use no credit", async () => {
  const s = setup();
  const a = s.scan({ startKey: "first-scan-1" });
  assert.equal(a.status, "running");
  assert.equal(s.scan({ startKey: "first-scan-1" }).id, a.id, "a retried start is the same scan");
  s.finish(a.id);
  assert.equal(await code(() => s.scan()), "quota_exhausted");
  const acc = s.p.account(s.user);
  assert.equal(acc.scans!.remaining, 0);
  assert.equal(acc.canScan, false);
  assert.deepEqual(acc.blockedBy, ["quota_exhausted"]);
});

test("a scan that fails before any page gives its credit back", async () => {
  const s = setup();
  const a = s.scan();
  s.p.finishAssessment(s.p.userScanInstallation(s.user, a.id), a.id, { status: "failed", error: "page did not load" });
  assert.equal(s.p.account(s.user).scans!.remaining, 1);
});

test("targets: internal hosts are refused, authorization must be confirmed, and the confirmation is audited", async () => {
  const s = setup();
  for (const h of ["localhost", "127.0.0.1", "10.1.2.3", "192.168.0.10", "169.254.169.254", "[::1]", "metadata.google.internal", "app.local"]) assert.ok(isRestrictedHost(h.replace(/^\[|\]$/g, "")), h);
  for (const h of ["example.com", "8.8.8.8", "shop.example.co.in"]) assert.ok(!isRestrictedHost(h), h);
  assert.equal(await code(() => s.scan({ targetUrl: "http://localhost:4517/" })), "target_restricted");
  assert.equal(await code(() => s.scan({ targetUrl: "http://169.254.169.254/latest" })), "target_restricted");
  assert.equal(await code(() => s.scan({ authorizationConfirmed: false })), "authorization_required");
  assert.equal(s.p.account(s.user).scans!.used, 0, "no credit used by refusals");
  s.scan();
  const e = s.p.listAudit({ action: "scope.add" })[0]!;
  assert.match(e.reason ?? "", /Authorization confirmed by riya@example.com/);
  const local = setup({ allowPrivate: true });
  assert.equal(local.scan({ targetUrl: "http://localhost:4517/" }).status, "running", "allowed in local development mode");
});

test("buying a plan: nothing activates until the payment is verified; then credits and expiry follow the plan", async () => {
  const s = setup();
  s.finish(s.scan().id);
  const { paymentId, token } = await s.buy("plan_monthly");
  assert.equal(s.p.account(s.user).plan!.name, "Free", "an unpaid order changes nothing");
  assert.equal(await code(() => s.p.checkoutSession(paymentId, "snc_wrong")), "not_found");
  const sess = s.p.checkoutSession(paymentId, token);
  assert.equal(sess.amount, 159900);
  assert.equal(sess.currency, "INR");
  assert.equal(await code(() => s.p.verifyCheckout(paymentId, token, { providerOrderId: sess.orderId, providerPaymentId: "pay_fake", signature: "00".repeat(32) })), "payment_unverified");
  const paid = s.p.devCompleteCheckout(paymentId, token, "paid");
  assert.equal(paid.status, "paid");
  const acc = s.p.account(s.user);
  assert.equal(acc.plan!.name, "Monthly");
  assert.deepEqual([acc.scans!.total, acc.scans!.remaining], [100, 100]);
  assert.equal(acc.subscription!.periodEnd, new Date(s.clock.now().getTime() + 30 * DAY).toISOString());
  assert.equal(s.p.devCompleteCheckout(paymentId, token, "paid").status, "paid", "a repeated confirmation is a no-op");
  assert.equal(s.p.account(s.user).scans!.total, 100, "not granted twice");
  assert.equal(s.p.listAudit({ action: "subscription.activate" }).length, 1);
});

test("a declined payment activates nothing; the free plan cannot be bought; purchases need a provider", async () => {
  const s = setup();
  const { paymentId, token } = await s.buy("plan_weekly");
  assert.equal(s.p.devCompleteCheckout(paymentId, token, "failed").status, "failed");
  assert.equal(s.p.account(s.user).plan!.name, "Free");
  assert.equal(await code(() => s.buy("plan_free")), "invalid_request");
  const none = setup({ payments: "none" });
  assert.equal(await code(() => none.buy("plan_weekly")), "payments_unavailable");
  assert.equal(none.p.account(none.user).canPurchase, false);
});

test("renewal: unused credits carry over and the new term starts when the current paid term ends", async () => {
  const s = setup();
  let r = await s.buy("plan_monthly");
  s.p.devCompleteCheckout(r.paymentId, r.token, "paid");
  const end1 = Date.parse(s.p.account(s.user).subscription!.periodEnd);
  for (let i = 0; i < 10; i++) s.finish(s.scan().id);
  s.clock.advance(5 * DAY);
  r = await s.buy("plan_weekly");
  s.p.devCompleteCheckout(r.paymentId, r.token, "paid");
  const acc = s.p.account(s.user);
  assert.equal(acc.plan!.name, "Weekly");
  // The unused free scan carried into Monthly (101); 10 used leaves 91, plus Weekly's 25.
  assert.deepEqual([acc.scans!.total, acc.scans!.used, acc.scans!.remaining], [91 + 25, 0, 116]);
  assert.equal(Date.parse(acc.subscription!.periodEnd), end1 + 7 * DAY);
  const ev = s.p.listAudit({ action: "subscription.activate" })[0]!;
  assert.equal(ev.details.carriedOver, 91);
});

test("an expired plan blocks scans until renewed; editing a plan never changes what was bought", async () => {
  const s = setup();
  const r = await s.buy("plan_weekly");
  s.p.devCompleteCheckout(r.paymentId, r.token, "paid");
  s.p.updatePlan(s.A, "plan_weekly", { scanQuota: 5, price: 49900 });
  assert.equal(s.p.account(s.user).scans!.total, 25 + 1, "the snapshot is kept (plus the unused free scan)");
  s.clock.advance(8 * DAY);
  assert.equal(s.p.account(s.user).subscription!.status, "expired");
  assert.equal(await code(() => s.scan()), "subscription_inactive");
  const again = await s.buy("plan_weekly");
  assert.equal(s.p.checkoutSession(again.paymentId, again.token).amount, 49900, "the new price applies to new purchases");
  s.p.devCompleteCheckout(again.paymentId, again.token, "paid");
  assert.deepEqual([s.p.account(s.user).scans!.total, s.p.account(s.user).canScan], [5, true], "expired credits are not carried");
});

test("Razorpay: order creation, payment signature and webhook signature are verified server-side", async () => {
  const s = setup({ payments: "razorpay" });
  const { paymentId, token } = await s.buy("plan_yearly");
  const sess = s.p.checkoutSession(paymentId, token);
  assert.equal(sess.keyId, "rzp_test_key");
  assert.match(sess.orderId, /^order_/);
  const good = createHmac("sha256", "rzp_secret").update(`${sess.orderId}|pay_123`).digest("hex");
  assert.equal(await code(() => s.p.verifyCheckout(paymentId, token, { providerOrderId: sess.orderId, providerPaymentId: "pay_123", signature: good.replace(/.$/, good.endsWith("0") ? "1" : "0") })), "payment_unverified");
  assert.equal(await code(() => s.p.verifyCheckout(paymentId, token, { providerOrderId: "order_other", providerPaymentId: "pay_123", signature: good })), "payment_unverified");
  assert.equal(await code(() => s.p.devCompleteCheckout(paymentId, token, "paid")), "forbidden", "no test payments with a real provider");
  // The webhook arrives first and activates; the checkout confirmation afterwards is a no-op.
  const raw = JSON.stringify({ event: "payment.captured", payload: { payment: { entity: { id: "pay_123", order_id: sess.orderId } } } });
  assert.ok(s.rzp.verifyWebhook(raw, createHmac("sha256", "whsec").update(raw).digest("hex")));
  assert.ok(!s.rzp.verifyWebhook(raw, createHmac("sha256", "other").update(raw).digest("hex")));
  assert.deepEqual(s.p.handleWebhook("razorpay", "evt_1", "payment.captured", { orderId: sess.orderId, paymentId: "pay_123" }), { processed: true });
  assert.deepEqual(s.p.handleWebhook("razorpay", "evt_1", "payment.captured", { orderId: sess.orderId, paymentId: "pay_123" }), { duplicate: true });
  assert.equal(s.p.verifyCheckout(paymentId, token, { providerOrderId: sess.orderId, providerPaymentId: "pay_123", signature: good }).status, "paid");
  assert.equal(s.p.account(s.user).scans!.total, 1000 + 1, "yearly credits plus the unused free scan, granted once");
  s.p.handleWebhook("razorpay", "evt_2", "refund.processed", { paymentId: "pay_123" });
  assert.equal(s.p.listPayments({ userId: s.user.id }).items[0]!.status, "refunded");
});

test("extension and portal sessions are separate token kinds", () => {
  const s = setup();
  const ext = s.p.login("riya@example.com", "riya-pass-2026", "extension");
  const web = s.p.login("riya@example.com", "riya-pass-2026", "portal");
  assert.match(ext.token, /^sne_/);
  assert.equal(s.p.sessionUser(ext.token, "extension")?.id, s.user.id);
  assert.equal(s.p.sessionUser(ext.token, "portal"), null);
  assert.equal(s.p.sessionUser(web.token, "extension"), null);
  s.clock.advance(13 * 60 * 60_000);
  assert.ok(s.p.sessionUser(ext.token, "extension"), "extension sessions survive a browser restart");
  s.p.logout(ext.token);
  assert.equal(s.p.sessionUser(ext.token, "extension"), null);
});

test("admin tools: users with plans and filters, manual plan assignment, plan creation, password reset links", async () => {
  const s = setup();
  const sa = s.A as Actor & { kind: "user" };
  const list = s.p.listUsersWithPlans({ planId: "plan_free" });
  assert.equal(list.total, 1);
  assert.equal(list.items[0]!.email, "riya@example.com");
  assert.equal(s.p.listUsersWithPlans({ source: "extension" }).total, 1);
  s.p.assignPlan(sa, s.p.account(s.user).workspace!.id, "plan_monthly", "goodwill for beta tester");
  assert.equal(s.p.account(s.user).plan!.name, "Monthly");
  assert.ok(s.p.listAudit({ action: "subscription.activate" })[0]!.details.ref.includes("goodwill"));
  assert.equal(await code(() => s.p.createPlan(sa, { name: "Bad", selfServe: true, quotaMode: "monthly" })), "invalid_request");
  const q = s.p.createPlan(sa, { name: "Quarterly", quotaMode: "term", validityDays: 90, scanQuota: 300, price: 399900, currency: "INR", billingInterval: "custom", selfServe: true });
  assert.equal(q.active, false, "new plans start inactive");
  assert.ok(!s.p.publicPlans().some((x) => x.name === "Quarterly"));
  s.p.updatePlan(sa, q.id, { active: true });
  assert.ok(s.p.publicPlans().some((x) => x.name === "Quarterly" && x.price === 399900));
  const { token } = s.p.login("riya@example.com", "riya-pass-2026", "extension");
  const link = s.p.createPasswordReset(sa, s.user.id);
  const resetToken = link.resetPath.split("/reset/")[1]!;
  s.p.completePasswordReset(resetToken, "new-riya-pass-2026");
  assert.equal(s.p.sessionUser(token, "extension"), null, "all sessions revoked");
  assert.equal(await code(() => s.p.completePasswordReset(resetToken, "again-riya-pass-1")), "reset_invalid", "single use");
  assert.ok(s.p.login("riya@example.com", "new-riya-pass-2026").token);
  const d = s.p.userDetail(s.user.id);
  assert.equal(d.user.signupSource, "extension");
  assert.ok(d.audit.some((e) => e.action === "user.password_reset"));
});

test("dashboard: sign-ups, free vs paid, revenue, payments and scans come from the records", async () => {
  const s = setup();
  s.finish(s.scan().id);
  const r = await s.buy("plan_weekly");
  s.p.devCompleteCheckout(r.paymentId, r.token, "paid");
  const bad = await s.buy("plan_monthly");
  s.p.devCompleteCheckout(bad.paymentId, bad.token, "failed");
  const other = s.p.register({ name: "Om", email: "om@example.com", password: "om-pass-123456", source: "portal" });
  void other;
  const o = s.p.platformOverview();
  assert.equal(o.metrics.selfServeSignups, 2);
  assert.equal(o.metrics.freeWorkspaces, 1);
  assert.equal(o.metrics.paidWorkspaces, 1);
  assert.equal(o.metrics.successfulPayments, 1);
  assert.equal(o.metrics.failedPayments, 1);
  assert.equal(o.metrics.totalScans, 1);
  assert.deepEqual(o.revenue.map((x) => [x.currency, Number(x.amount)]), [["INR", 59900]]);
  assert.equal(o.charts.scansByPlan[0]!.plan, "Free");
});

test("admin upgrade/downgrade: direction is recorded; carrying unused scans is the admin's choice", async () => {
  const s = setup();
  const sa = s.A as Actor & { kind: "user" };
  const org = s.p.account(s.user).workspace!.id;
  const up = s.p.assignPlan(sa, org, "plan_yearly", "enterprise trial", { carryOver: true });
  assert.equal(up.direction, "upgrade");
  assert.equal(up.entitlements.assessments.limit, 1000 + 1, "the unused free scan is kept");
  for (let i = 0; i < 3; i++) s.finish(s.scan().id);
  const down = s.p.assignPlan(sa, org, "plan_weekly", "customer asked to downgrade", { carryOver: false });
  assert.equal(down.direction, "downgrade");
  assert.deepEqual([down.entitlements.assessments.limit, down.entitlements.assessments.used], [25, 0], "a fresh Weekly term, unused scans dropped");
  assert.equal(down.subscription!.periodEnd, new Date(s.clock.now().getTime() + 7 * DAY).toISOString(), "starts now");
  const actions = s.p.listAudit({ action: "subscription." }).map((e) => e.action);
  assert.ok(actions.includes("subscription.upgrade") && actions.includes("subscription.downgrade"));
  assert.equal(s.p.listAudit({ action: "subscription.downgrade" })[0]!.reason, "customer asked to downgrade");
});

test("admin increase/decrease: scans and days move within limits, and every change is audited", async () => {
  const s = setup();
  const sa = s.A as Actor & { kind: "user" };
  const org = s.p.account(s.user).workspace!.id;
  s.p.assignPlan(sa, org, "plan_monthly", "pilot", { carryOver: false });
  for (let i = 0; i < 4; i++) s.finish(s.scan().id);
  const end0 = Date.parse(s.p.account(s.user).subscription!.periodEnd);
  let e = s.p.adjustTerm(sa, org, { scansDelta: 50, daysDelta: 10, reason: "extra for launch" });
  assert.deepEqual([e.assessments.limit, e.assessments.used, e.assessments.remaining], [150, 4, 146]);
  assert.equal(Date.parse(e.assessments.expiresAt!), end0 + 10 * DAY);
  e = s.p.adjustTerm(sa, org, { scansDelta: -140, reason: "correction" });
  assert.deepEqual([e.assessments.limit, e.assessments.remaining], [10, 6]);
  assert.equal(await code(() => s.p.adjustTerm(sa, org, { scansDelta: -7, reason: "too much" })), "invalid_request", "can't go below the 4 used");
  assert.equal(await code(() => s.p.adjustTerm(sa, org, { daysDelta: -400, reason: "too much" })), "invalid_request", "can't end before it started");
  assert.equal(await code(() => s.p.adjustTerm(sa, org, { reason: "nothing" })), "invalid_request");
  assert.equal(await code(() => s.p.adjustTerm(sa, org, { scansDelta: 1, reason: " " })), "invalid_request", "a reason is required");
  const inc = s.p.listAudit({ action: "subscription.increase" })[0]!;
  assert.deepEqual([inc.details.before.scans, inc.details.after.scans], [100, 150]);
  assert.equal(s.p.listAudit({ action: "subscription.decrease" })[0]!.details.scansDelta, -140);
  // Organization (monthly) plans are adjusted with Change subscription / quota overrides instead.
  const { org: biz } = s.p.createOrganization(s.A, { name: "Biz", ownerEmail: "o@biz.test", planId: "plan_business" });
  assert.equal(await code(() => s.p.adjustTerm(sa, biz.id, { scansDelta: 5, reason: "x" })), "not_a_scan_plan");
});

test("moving between a scan plan and an organization plan is a switch, not an upgrade or downgrade", () => {
  const s = setup();
  const sa = s.A as Actor & { kind: "user" };
  const org = s.p.account(s.user).workspace!.id;
  assert.equal(s.p.assignPlan(sa, org, "plan_business", "moved to a team contract").direction, "switch");
  assert.equal(s.p.entitlements(org).quotaMode, "monthly");
  assert.ok(s.p.listAudit({ action: "subscription.switch" }).length === 1);
});
