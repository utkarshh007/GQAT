import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { generateKey, hashKey, KEY_PATTERN, LicenceStore, PLANS, RateLimiter } from "../src/licences.ts";

describe("licence keys", () => {
  it("have the gq_live_ + 32 base62 format and are unique", () => {
    const keys = new Set(Array.from({ length: 200 }, generateKey));
    assert.equal(keys.size, 200);
    for (const k of keys) assert.match(k, /^gq_live_[0-9A-Za-z]{32}$/);
  });

  it("are stored only as a SHA-256 hash", () => {
    const store = new LicenceStore(":memory:");
    const { key, licence } = store.issue("Acme QA", "team");
    const rows = store.db.prepare("SELECT * FROM licences").all() as Record<string, unknown>[];
    assert.equal(rows.length, 1);
    const dump = JSON.stringify(rows);
    assert.ok(!dump.includes(key), "plaintext key must not be stored");
    assert.equal(rows[0]!.key_hash, hashKey(key));
    assert.match(String(rows[0]!.key_hash), /^[0-9a-f]{64}$/);
    assert.equal(licence.plan, "team");
    assert.equal(store.findByKey(key)?.id, licence.id);
    store.close();
  });

  it("rejects unknown, malformed and empty keys", () => {
    const store = new LicenceStore(":memory:");
    store.issue("Acme");
    assert.equal(store.findByKey(generateKey()), null);
    assert.equal(store.findByKey("gq_live_short"), null);
    assert.equal(store.findByKey(""), null);
    assert.ok(!KEY_PATTERN.test("ns_test_" + "a".repeat(32)));
    store.close();
  });

  it("validates client name and plan on issue", () => {
    const store = new LicenceStore(":memory:");
    assert.throws(() => store.issue("  "), /client name/);
    assert.throws(() => store.issue("Acme", "platinum"), /unknown plan/);
    store.close();
  });

  it("revokes by id and by key", () => {
    const store = new LicenceStore(":memory:");
    const a = store.issue("A");
    const b = store.issue("B");
    assert.equal(store.revoke(a.licence.id), true);
    assert.equal(store.revoke(a.licence.id), false, "already revoked");
    assert.equal(store.revoke(b.key), true);
    assert.ok(store.findByKey(a.key)?.revokedAt);
    assert.ok(store.findByKey(b.key)?.revokedAt);
    assert.equal(store.revoke("lic_nope"), false);
    store.close();
  });
});

describe("usage metering and plan limits", () => {
  it("counts distinct runs and actions per month", () => {
    const store = new LicenceStore(":memory:");
    const { licence } = store.issue("A");
    store.meter(licence, "decide", "r1");
    store.meter(licence, "decide", "r1");
    store.meter(licence, "judge", "r1");
    store.meter(licence, "report", "r1");
    store.meter(licence, "decide", "r2");
    assert.deepEqual(store.usage(licence.id), { runsThisMonth: 2, actionsThisMonth: 4, judgesThisMonth: 1, reportsThisMonth: 1 });
    store.close();
  });

  it("stores no run ids in plaintext", () => {
    const store = new LicenceStore(":memory:");
    const { licence } = store.issue("A");
    store.meter(licence, "decide", "my-secret-run-name");
    const dump = JSON.stringify(store.db.prepare("SELECT * FROM runs").all());
    assert.ok(!dump.includes("my-secret-run-name"));
    store.close();
  });

  it("refuses a new run past the monthly run limit but lets existing runs continue", () => {
    const store = new LicenceStore(":memory:");
    const { licence } = store.issue("A", "trial");
    for (let i = 0; i < PLANS.trial.runsPerMonth; i++) assert.equal(store.meter(licence, "decide", `run-${i}`).ok, true);
    const over = store.meter(licence, "decide", "run-new");
    assert.equal(over.ok, false);
    assert.match((over as { error: string }).error, /20 runs per month/);
    assert.equal(store.meter(licence, "decide", "run-0").ok, true, "an existing run may continue");
    assert.equal(store.usage(licence.id).runsThisMonth, 20);
    store.close();
  });

  it("refuses actions past the monthly action limit", () => {
    const store = new LicenceStore(":memory:");
    const { licence } = store.issue("A", "trial");
    for (let i = 0; i < PLANS.trial.actionsPerMonth; i++) store.meter(licence, "decide", "run-1");
    const over = store.meter(licence, "decide", "run-1");
    assert.equal(over.ok, false);
    assert.match((over as { error: string }).error, /5000 actions per month/);
    assert.equal(store.meter(licence, "judge", "run-1").ok, false, "judge counts as an action");
    assert.equal(store.meter(licence, "report", "run-1").ok, true, "reports are not actions");
    assert.equal(store.usage(licence.id).actionsThisMonth, 5000);
    store.close();
  });

  it("resets with the calendar month (UTC)", () => {
    let now = new Date("2026-10-31T23:59:00Z");
    const store = new LicenceStore(":memory:", { now: () => now });
    const { licence } = store.issue("A");
    store.meter(licence, "decide", "r1");
    assert.equal(store.usage(licence.id).actionsThisMonth, 1);
    now = new Date("2026-11-01T00:01:00Z");
    assert.equal(store.usage(licence.id).actionsThisMonth, 0);
    store.meter(licence, "decide", "r1");
    assert.deepEqual(store.usage(licence.id), { runsThisMonth: 1, actionsThisMonth: 1, judgesThisMonth: 0, reportsThisMonth: 0 });
    store.close();
  });
});

describe("rate limiter", () => {
  it("allows a burst, then refills at the configured rate", () => {
    let t = 0;
    const rl = new RateLimiter(10, 20, () => t);
    for (let i = 0; i < 20; i++) assert.equal(rl.take("lic").ok, true);
    const refused = rl.take("lic");
    assert.equal(refused.ok, false);
    assert.ok(!refused.ok && refused.retryAfterMs > 0 && refused.retryAfterMs <= 100);
    t += 100; // 0.1 s at 10/s = 1 token
    assert.equal(rl.take("lic").ok, true);
    assert.equal(rl.take("lic").ok, false);
    assert.equal(rl.take("other").ok, true, "buckets are per licence");
    t += 10_000;
    for (let i = 0; i < 20; i++) assert.equal(rl.take("lic").ok, true);
    assert.equal(rl.take("lic").ok, false, "never more than the burst");
  });
});
