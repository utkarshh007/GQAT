// Usage: npm run setup-local-testing
//
// Prepares a freshly started local service for hands-on testing, so a tester can sign up in the extension and run
// scan after scan without hitting the quota the public Free plan is meant to enforce.
//
// It raises the Free plan's scan allowance (1 scan by default — deliberate for a real deployment, useless for a
// test session) and reports what the service needs for local targets. It changes nothing else, and it refuses to
// run against a production server.
import { loadConfig } from "../src/config.ts";
import { LicenceStore } from "../src/licences.ts";

const SCANS = Number(process.env.LOCAL_SCAN_QUOTA ?? 500);

const config = loadConfig();
if (config.production) {
  console.error("Refusing to run: NODE_ENV=production. This script is for a local test machine only.");
  process.exit(1);
}
if (!Number.isFinite(SCANS) || SCANS < 1 || SCANS > 100_000) {
  console.error("LOCAL_SCAN_QUOTA must be a number between 1 and 100000.");
  process.exit(1);
}

const store = new LicenceStore(config.databasePath);
try {
  const row = store.db.prepare("SELECT id, name, scan_quota FROM plans WHERE id = 'plan_free'").get() as
    | { id: string; name: string; scan_quota: number }
    | undefined;
  if (!row) {
    console.error(`No Free plan found in ${config.databasePath}. Start the service once so the database is created, then run this again.`);
    process.exit(1);
  }
  store.db.prepare("UPDATE plans SET scan_quota = ?, description = ?, updated_at = ? WHERE id = 'plan_free'")
    .run(SCANS, `Local testing: ${SCANS} URL scans.`, new Date().toISOString());

  console.log(`Free plan scan allowance: ${row.scan_quota} -> ${SCANS}`);
  console.log(`  database: ${config.databasePath}`);
  console.log("");
  console.log("Anyone who creates an account in the extension now gets a personal workspace on this plan.");
  console.log("Existing accounts keep the allowance they were given: create a new account, or raise it in the portal.");
  if (!config.allowPrivateTargets) {
    console.log("");
    console.log("Note: scanning localhost or a private address is refused. To test against a local app, start the");
    console.log("service with ALLOW_PRIVATE_TARGETS=1 (it is ignored when NODE_ENV=production).");
  }
} catch (err) {
  console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
} finally {
  store.close();
}
