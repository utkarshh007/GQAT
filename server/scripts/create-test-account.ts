// Usage: npm run create-test-account -- <email> ["Full Name"]
//
// Creates (or tops up) one scanning account for a QA team: a workspace with a large scan allowance and concurrent
// scanning enabled, so several testers can sign in to the same account and each run their own scans independently,
// at the same time, without waiting for one another. (The plan an account signs up on allows only a few at a time.)
//
// Only this account is changed. The Free plan, and everybody else's workspace, are left exactly as they are: a
// term subscription keeps the plan as it was bought, in its own snapshot, so the allowance is set there.
//
//   SCANS=1000            how many scans the account may run      (default 1000)
//   CONCURRENT=100        how many may run at the same time       (default 100: one per tester, with room to spare)
//   PASSWORD=...          set the password instead of generating one (at least 12 characters)
import { randomBytes } from "node:crypto";
import { loadConfig } from "../src/config.ts";
import { LicenceStore } from "../src/licences.ts";
import { Portal } from "../src/portal/portal.ts";

const [emailArg, nameArg] = process.argv.slice(2);
const SCANS = Number(process.env.SCANS ?? 1000);
const CONCURRENT = Number(process.env.CONCURRENT ?? 100);

if (!emailArg) {
  console.error('usage: npm run create-test-account -- <email> ["Full Name"]');
  process.exit(1);
}
for (const [label, n] of [["SCANS", SCANS], ["CONCURRENT", CONCURRENT]] as const) {
  if (!Number.isFinite(n) || n < 1 || n > 1_000_000) {
    console.error(`${label} must be a number between 1 and 1000000.`);
    process.exit(1);
  }
}

const email = emailArg.trim().toLowerCase();
const name = (nameArg ?? email.split("@")[0]!).trim();
const password = process.env.PASSWORD ?? randomBytes(15).toString("base64url");
if (password.length < 12) {
  console.error("PASSWORD must be at least 12 characters.");
  process.exit(1);
}

const config = loadConfig();
const store = new LicenceStore(config.databasePath);
try {
  const portal = new Portal(store.db);
  const db = store.db;

  const existing = db.prepare("SELECT id, name FROM users WHERE lower(email) = ?").get(email) as { id: string; name: string } | undefined;
  let userId: string;
  let created: boolean;
  if (existing) {
    userId = existing.id;
    created = false;
    if (process.env.PASSWORD) {
      console.error("This account already exists; its password was not changed. Use the portal to reset it.");
      process.exit(1);
    }
  } else {
    const user = portal.register({ name, email, password, source: "portal" });
    userId = user.id;
    created = true;
  }

  // The account's own workspace: the one it owns personally.
  const org = db.prepare("SELECT o.id, o.name FROM organizations o WHERE o.personal_owner_id = ?").get(userId) as { id: string; name: string } | undefined;
  if (!org) {
    console.error("This account has no personal workspace, so there is nothing to top up.");
    process.exit(1);
  }

  const sub = db.prepare("SELECT plan_id, plan_snapshot, credits_total FROM subscriptions WHERE org_id = ?").get(org.id) as
    | { plan_id: string; plan_snapshot: string | null; credits_total: number | null }
    | undefined;
  if (!sub) {
    console.error("This workspace has no subscription. Create the account through the extension first.");
    process.exit(1);
  }

  // A term subscription is served from its snapshot, so the allowance and the concurrency limit are set there.
  const snapshot = { ...(sub.plan_snapshot ? JSON.parse(sub.plan_snapshot) : {}), scanQuota: SCANS, maxConcurrent: CONCURRENT, name: "QA team" };
  db.prepare("UPDATE subscriptions SET credits_total = ?, plan_snapshot = ?, status = 'active', updated_at = ? WHERE org_id = ?")
    .run(SCANS, JSON.stringify(snapshot), new Date().toISOString(), org.id);

  const ent = portal.entitlements(org.id);
  console.log("");
  console.log(`${created ? "Account created" : "Account updated"}: ${email}`);
  console.log(`  workspace:        ${org.name}`);
  console.log(`  scans allowed:    ${ent.assessments.limit}`);
  console.log(`  scans used:       ${ent.assessments.used}`);
  console.log(`  concurrent scans: enabled, up to ${ent.assessments.maxConcurrent} at once (${ent.assessments.running} running now)`);
  console.log(`  can start a scan: ${ent.canStart ? "yes" : `no (${ent.blockedBy.join(", ")})`}`);
  console.log(`  database:         ${config.databasePath}`);
  if (created) {
    console.log("");
    console.log(`  password: ${password}`);
    console.log("");
    console.log("Shown once. Share it with the testers: each signs in from their own extension panel and scans independently.");
  }
} catch (err) {
  console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
} finally {
  store.close();
}
