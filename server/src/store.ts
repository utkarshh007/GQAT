// The server's database, per-account usage metering for the AI brain, and per-account rate limits.
// Only counts and timestamps are stored, never page content.
import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export type BrainLimits = { runsPerMonth: number; actionsPerMonth: number };

/**
 * A safety ceiling on the AI brain per signed-in account per month. Scans themselves are limited by the account's
 * plan (each one is reserved with the server first), so this only stops runaway use of the AI key.
 */
export const BRAIN_LIMITS: BrainLimits = { runsPerMonth: 1_000, actionsPerMonth: 200_000 };

export type Usage = { runsThisMonth: number; actionsThisMonth: number; judgesThisMonth: number; reportsThisMonth: number };

/** What a metered call consumes: decide and judge count as actions, every call registers its run. */
export type MeterKind = "decide" | "judge" | "report";

export type MeterResult = { ok: true } | { ok: false; error: string };

export function monthOf(d: Date): string {
  return d.toISOString().slice(0, 7); // UTC "YYYY-MM"
}

export class Store {
  readonly db: DatabaseSync;
  private readonly now: () => Date;
  private readonly limits: BrainLimits;

  constructor(path: string, opts: { now?: () => Date; limits?: BrainLimits } = {}) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.now = opts.now ?? (() => new Date());
    this.limits = opts.limits ?? BRAIN_LIMITS;
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS brain_usage (
        user_id TEXT NOT NULL,
        month TEXT NOT NULL,
        runs INTEGER NOT NULL DEFAULT 0,
        actions INTEGER NOT NULL DEFAULT 0,
        judges INTEGER NOT NULL DEFAULT 0,
        reports INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (user_id, month)
      );
      CREATE TABLE IF NOT EXISTS brain_runs (
        user_id TEXT NOT NULL,
        month TEXT NOT NULL,
        run_hash TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        PRIMARY KEY (user_id, month, run_hash)
      );
    `);
  }

  close(): void {
    this.db.close();
  }

  usage(userId: string, month = monthOf(this.now())): Usage {
    const row = this.db
      .prepare("SELECT runs, actions, judges, reports FROM brain_usage WHERE user_id = ? AND month = ?")
      .get(userId, month) as { runs: number; actions: number; judges: number; reports: number } | undefined;
    return {
      runsThisMonth: row?.runs ?? 0,
      actionsThisMonth: row?.actions ?? 0,
      judgesThisMonth: row?.judges ?? 0,
      reportsThisMonth: row?.reports ?? 0,
    };
  }

  /**
   * Checks the monthly ceiling and records one call atomically. A run is counted the first time its runId is seen
   * this month (only a hash of the runId is kept). decide and judge each count as one action. Returns an error (for
   * a 402) without recording anything when the call would go over the ceiling.
   */
  meter(userId: string, kind: MeterKind, runId: string): MeterResult {
    const limits = this.limits;
    const now = this.now();
    const month = monthOf(now);
    const runHash = createHash("sha256").update(`${userId}:${runId}`).digest("hex").slice(0, 32);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const usage = this.usage(userId, month);
      const seen = this.db.prepare("SELECT 1 FROM brain_runs WHERE user_id = ? AND month = ? AND run_hash = ?").get(userId, month, runHash);
      if (!seen && usage.runsThisMonth >= limits.runsPerMonth) {
        this.db.exec("ROLLBACK");
        return { ok: false, error: `monthly limit reached: ${limits.runsPerMonth} AI-assisted runs per account` };
      }
      const isAction = kind === "decide" || kind === "judge";
      if (isAction && usage.actionsThisMonth >= limits.actionsPerMonth) {
        this.db.exec("ROLLBACK");
        return { ok: false, error: `monthly limit reached: ${limits.actionsPerMonth} AI actions per account` };
      }
      const ts = now.toISOString();
      if (!seen) this.db.prepare("INSERT INTO brain_runs (user_id, month, run_hash, first_seen) VALUES (?, ?, ?, ?)").run(userId, month, runHash, ts);
      this.db
        .prepare(
          `INSERT INTO brain_usage (user_id, month, runs, actions, judges, reports, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (user_id, month) DO UPDATE SET
             runs = runs + excluded.runs,
             actions = actions + excluded.actions,
             judges = judges + excluded.judges,
             reports = reports + excluded.reports,
             updated_at = excluded.updated_at`,
        )
        .run(userId, month, seen ? 0 : 1, isAction ? 1 : 0, kind === "judge" ? 1 : 0, kind === "report" ? 1 : 0, ts);
      this.db.exec("COMMIT");
      return { ok: true };
    } catch (err) {
      if (this.db.isTransaction) this.db.exec("ROLLBACK");
      throw err;
    }
  }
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

export type RateLimits = Record<"decide" | "judge" | "report", { rate: number; burst: number }>;

// No route hands out more than five requests at a time, and none refills faster than five a second.
export const DEFAULT_RATE_LIMITS: RateLimits = {
  decide: { rate: 5, burst: 5 },
  judge: { rate: 2, burst: 5 },
  report: { rate: 1, burst: 3 },
};
