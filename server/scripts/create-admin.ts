// Usage: npm run create-admin -- <email> "<name>" [super_admin|operations_admin|billing_admin|security_auditor]
// Creates a platform administrator for the operations portal and prints a generated password exactly once.
// There is no public sign-up: the first super admin is created here, on the server host.
import { randomBytes } from "node:crypto";
import { loadConfig } from "../src/config.ts";
import { LicenceStore } from "../src/licences.ts";
import { Portal } from "../src/portal/portal.ts";
import { PLATFORM_ROLES, type PlatformRole } from "../src/portal/rbac.ts";

const [email, name, role = "super_admin"] = process.argv.slice(2);
if (!email || !name || !PLATFORM_ROLES.includes(role as PlatformRole)) {
  console.error(`usage: npm run create-admin -- <email> "<name>" [${PLATFORM_ROLES.join("|")}]`);
  process.exit(1);
}
const config = loadConfig();
const store = new LicenceStore(config.databasePath);
try {
  const portal = new Portal(store.db);
  const password = randomBytes(18).toString("base64url");
  const user = portal.createUser({ email, name, password, platformRole: role as PlatformRole });
  portal.audit({ kind: "system", label: "create-admin script" }, { action: "user.create_admin", resourceType: "user", resourceId: user.id, details: { email: user.email, role } });
  console.log(`Platform admin created: ${user.email} (${role})`);
  console.log(`  db:       ${config.databasePath}`);
  console.log("");
  console.log(`  password: ${password}`);
  console.log("");
  console.log("This password is shown only once. Sign in at /portal.");
} catch (err) {
  console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
} finally {
  store.close();
}
