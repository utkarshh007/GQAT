// Usage: npm run issue-licence -- "<client name>" [plan]
// Prints a new licence key exactly once. Only its SHA-256 hash is stored.
import { loadConfig } from "../src/config.ts";
import { LicenceStore, PLANS } from "../src/licences.ts";

const [client, plan = "trial"] = process.argv.slice(2);
if (!client) {
  console.error(`usage: npm run issue-licence -- "<client name>" [${Object.keys(PLANS).join("|")}]`);
  process.exit(1);
}
const config = loadConfig();
const store = new LicenceStore(config.databasePath);
try {
  const { key, licence } = store.issue(client, plan);
  const limits = PLANS[licence.plan];
  console.log(`Licence issued for ${licence.client}`);
  console.log(`  id:     ${licence.id}`);
  console.log(`  plan:   ${licence.plan} (${limits.runsPerMonth} runs, ${limits.actionsPerMonth} actions per month)`);
  console.log(`  db:     ${config.databasePath}`);
  console.log("");
  console.log(`  key:    ${key}`);
  console.log("");
  console.log("This key is shown only once and cannot be recovered. Send it to the client securely.");
} catch (err) {
  console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
} finally {
  store.close();
}
