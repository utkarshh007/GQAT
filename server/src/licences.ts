// Licence keys (stored only as SHA-256 hashes), monthly usage metering and per-licence rate limits.
// Only counts and timestamps are stored; never page content.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export type PlanLimits = { runsPerMonth: number; actionsPerMonth: number };

export const PLANS = {
  trial: { runsPerMonth: 20, actionsPerMonth: 5_000 },
  team: { runsPerMonth: 500, actionsPerMonth: 200_000 },
  enterprise: { runsPerMonth: 5_000, actionsPerMonth: 2_000_000 },
} as const satisfies Record<string, PlanLimits>;

export type Plan = keyof typeof PLANS;
export const isPlan = (p: string): p is Plan => Object.hasOwn(PLANS, p);

export type Licence = {
  id: string;
  client: string;
  plan: Plan;
  keyPrefix: string;
  createdAt: string;
  revokedAt: string | null;
};

export type Usage = { runsThisMonth: number; actionsThisMonth: number; judgesThisMonth: number; reportsThisMonth: number };

/** What a metered call consumes: decide and judge count as actions; every call registers its run. */
export type MeterKind = "decide" | "judge" | "report";

export type MeterResult = { ok: true } | { ok: false; error: string };

const KEY_PREFIX = "gq_live_";
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
export const KEY_PATTERN = /^gq_live_[0-9A-Za-z]{32}$/;

/** n uniformly random base62 characters (rejection sampling, no modulo bias). */
export function randomBase62(n: number): string {
  let out = "";
  while (out.length < n) {
    for (const b of randomBytes(n * 2)) {
      if (b < 248) out += BASE62[b % 62];
      if (out.length === n) break;
    }
  }
  return out;
}

export function generateKey(): string {
  return KEY_PREFIX + randomBase62(32);
}

export function hashKey(key: string): string {
  return createHash("sha256").update(key, "utf8").digest("hex");
}

export function monthOf(d: Date): string {
  return d.toISOString().slice(0, 7); // UTC "YYYY-MM"
}

type LicenceRow = {
  id: string;
  client: string;
  plan: string;
  key_prefix: string;
  created_at: string;
  revoked_at: string | null;
};

export class LicenceStore {
  readonly db: DatabaseSync;
  private readonly now: () => Date;

  constructor(path: string, opts: { now?: () => Date } = {}) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.now = opts.now ?? (() => new Date());
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS licences (
        id TEXT PRIMARY KEY,
        key_hash TEXT NOT NULL UNIQUE,
        key_prefix TEXT NOT NULL,
        client TEXT NOT NULL,
        plan TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked_at TEXT
      );
      CREATE TABLE IF NOT EXISTS usage (
        licence_id TEXT NOT NULL REFERENCES licences(id),
        month TEXT NOT NULL,
        runs INTEGER NOT NULL DEFAULT 0,
        actions INTEGER NOT NULL DEFAULT 0,
        judges INTEGER NOT NULL DEFAULT 0,
        reports INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (licence_id, month)
      );
      CREATE TABLE IF NOT EXISTS runs (
        licence_id TEXT NOT NULL REFERENCES licences(id),
        month TEXT NOT NULL,
        run_hash TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        PRIMARY KEY (licence_id, month, run_hash)
      );
    `);
  }

  close(): void {
    this.db.close();
  }

  /** Creates a licence and returns the plaintext key. The key is not stored and cannot be shown again. */
  issue(client: string, plan: string = "trial"): { key: string; licence: Licence } {
    const name = client.trim();
    if (!name || name.length > 200) throw new Error("client name must be 1-200 characters");
    if (!isPlan(plan)) throw new Error(`unknown plan "${plan}" (expected one of: ${Object.keys(PLANS).join(", ")})`);
    const key = generateKey();
    const licence: Licence = {
      id: `lic_${randomUUID().replaceAll("-", "").slice(0, 16)}`,
      client: name,
      plan,
      keyPrefix: key.slice(0, KEY_PREFIX.length + 4),
      createdAt: this.now().toISOString(),
      revokedAt: null,
    };
    this.db
      .prepare(
        "INSERT INTO licences (id, key_hash, key_prefix, client, plan, created_at) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(licence.id, hashKey(key), licence.keyPrefix, licence.client, licence.plan, licence.createdAt);
    return { key, licence };
  }

  /** Revokes by licence id or by plaintext key. Returns false if no such licence. */
  revoke(idOrKey: string): boolean {
    const res = KEY_PATTERN.test(idOrKey)
      ? this.db
          .prepare("UPDATE licences SET revoked_at = ? WHERE key_hash = ? AND revoked_at IS NULL")
          .run(this.now().toISOString(), hashKey(idOrKey))
      : this.db
          .prepare("UPDATE licences SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
          .run(this.now().toISOString(), idOrKey);
    return Number(res.changes) > 0;
  }

  list(): Licence[] {
    const rows = this.db.prepare("SELECT * FROM licences ORDER BY created_at").all() as unknown as LicenceRow[];
    return rows.map(toLicence);
  }

  /** Looks up a presented key. Returns null for malformed or unknown keys. */
  findByKey(key: string): Licence | null {
    if (!KEY_PATTERN.test(key)) return null;
    const row = this.db.prepare("SELECT * FROM licences WHERE key_hash = ?").get(hashKey(key)) as
      | LicenceRow
      | undefined;
    return row ? toLicence(row) : null;
  }

  usage(licenceId: string, month = monthOf(this.now())): Usage {
    const row = this.db
      .prepare("SELECT runs, actions, judges, reports FROM usage WHERE licence_id = ? AND month = ?")
      .get(licenceId, month) as { runs: number; actions: number; judges: number; reports: number } | undefined;
    return {
      runsThisMonth: row?.runs ?? 0,
      actionsThisMonth: row?.actions ?? 0,
      judgesThisMonth: row?.judges ?? 0,
      reportsThisMonth: row?.reports ?? 0,
    };
  }

  /**
   * Checks the plan limits and records one call atomically. A run is counted the first time its
   * runId is seen this month (only a hash of the runId is kept). decide and judge each count as one
   * action. Returns an error (for a 402) without recording anything when the call would exceed the plan.
   */
  meter(licence: Licence, kind: MeterKind, runId: string): MeterResult {
    const limits = PLANS[licence.plan];
    const now = this.now();
    const month = monthOf(now);
    const runHash = createHash("sha256").update(`${licence.id}:${runId}`).digest("hex").slice(0, 32);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const usage = this.usage(licence.id, month);
      const seen = this.db
        .prepare("SELECT 1 FROM runs WHERE licence_id = ? AND month = ? AND run_hash = ?")
        .get(licence.id, month, runHash);
      if (!seen && usage.runsThisMonth >= limits.runsPerMonth) {
        this.db.exec("ROLLBACK");
        return { ok: false, error: `plan limit reached: ${limits.runsPerMonth} runs per month on the ${licence.plan} plan` };
      }
      const isAction = kind === "decide" || kind === "judge";
      if (isAction && usage.actionsThisMonth >= limits.actionsPerMonth) {
        this.db.exec("ROLLBACK");
        return {
          ok: false,
          error: `plan limit reached: ${limits.actionsPerMonth} actions per month on the ${licence.plan} plan`,
        };
      }
      const ts = now.toISOString();
      if (!seen) {
        this.db
          .prepare("INSERT INTO runs (licence_id, month, run_hash, first_seen) VALUES (?, ?, ?, ?)")
          .run(licence.id, month, runHash, ts);
      }
      this.db
        .prepare(
          `INSERT INTO usage (licence_id, month, runs, actions, judges, reports, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (licence_id, month) DO UPDATE SET
             runs = runs + excluded.runs,
             actions = actions + excluded.actions,
             judges = judges + excluded.judges,
             reports = reports + excluded.reports,
             updated_at = excluded.updated_at`,
        )
        .run(
          licence.id,
          month,
          seen ? 0 : 1,
          isAction ? 1 : 0,
          kind === "judge" ? 1 : 0,
          kind === "report" ? 1 : 0,
          ts,
        );
      this.db.exec("COMMIT");
      return { ok: true };
    } catch (err) {
      if (this.db.isTransaction) this.db.exec("ROLLBACK");
      throw err;
    }
  }
}

function toLicence(row: LicenceRow): Licence {
  return {
    id: row.id,
    client: row.client,
    plan: isPlan(row.plan) ? row.plan : "trial",
    keyPrefix: row.key_prefix,
    createdAt: row.created_at,
    revokedAt: row.revoked_at,
  };
}

/** In-memory token bucket per key. `rate` tokens per second, up to `burst`. */
export class RateLimiter {
  private readonly buckets = new Map<string, { tokens: number; at: number }>();
  private readonly rate: number;
  private readonly burst: number;
  private readonly now: () => number;

  constructor(rate: number, burst: number, now: () => number = () => performance.now()) {
    this.rate = rate;
    this.burst = burst;
    this.now = now;
  }

  /** Takes one token; on refusal returns how long to wait. */
  take(key: string): { ok: true } | { ok: false; retryAfterMs: number } {
    const t = this.now();
    const b = this.buckets.get(key) ?? { tokens: this.burst, at: t };
    b.tokens = Math.min(this.burst, b.tokens + ((t - b.at) / 1000) * this.rate);
    b.at = t;
    this.buckets.set(key, b);
    if (b.tokens >= 1) {
      b.tokens -= 1;
      return { ok: true };
    }
    if (this.buckets.size > 50_000) this.prune(t);
    return { ok: false, retryAfterMs: Math.ceil(((1 - b.tokens) / this.rate) * 1000) };
  }

  private prune(t: number): void {
    for (const [k, b] of this.buckets) {
      if (b.tokens + ((t - b.at) / 1000) * this.rate >= this.burst) this.buckets.delete(k);
    }
  }
}

export type RateLimits = Record<"decide" | "judge" | "report" | "me", { rate: number; burst: number }>;

// No route hands out more than five requests at a time, and none refills faster than five a second.
export const DEFAULT_RATE_LIMITS: RateLimits = {
  decide: { rate: 5, burst: 5 },
  judge: { rate: 2, burst: 5 },
  report: { rate: 1, burst: 3 },
  me: { rate: 5, burst: 5 },
};
