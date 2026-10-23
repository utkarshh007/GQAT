// Usage: npm run revoke-licence -- <licence id | licence key>
//        npm run revoke-licence            (lists licences)
import { loadConfig } from "../src/config.ts";
import { LicenceStore } from "../src/licences.ts";

const target = process.argv[2];
const store = new LicenceStore(loadConfig().databasePath);
try {
  if (!target) {
    for (const l of store.list()) {
      const u = store.usage(l.id);
      console.log(
        `${l.id}  ${l.keyPrefix}…  ${l.plan.padEnd(10)} ${l.revokedAt ? "REVOKED" : "active "}  runs=${u.runsThisMonth} actions=${u.actionsThisMonth}  ${l.client}`,
      );
    }
    console.log("\nTo revoke: npm run revoke-licence -- <licence id>");
  } else if (store.revoke(target)) {
    console.log("Licence revoked.");
  } else {
    console.error("No active licence matches.");
    process.exitCode = 1;
  }
} finally {
  store.close();
}
