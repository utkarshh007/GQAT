// Store build: SERVICE_URL=https://api.yourdomain.com npm run release
// Builds dist/ with that service address baked in, checks it, and packs netras-spider-<version>.zip for the Chrome
// Web Store, Microsoft Edge Add-ons and Opera Add-ons (the same zip for all three).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const fail = (msg) => {
  console.error(`✖ ${msg}`);
  process.exit(1);
};

const raw = process.env.SERVICE_URL ?? "";
let url;
try {
  url = new URL(raw);
} catch {
  fail("Set SERVICE_URL to the production service address, e.g. SERVICE_URL=https://api.yourdomain.com npm run release");
}
if (url.protocol !== "https:") fail(`SERVICE_URL must use https:// (got ${url.protocol}).`);
if (/(^|\.)(localhost|example|example\.com|test|invalid)$|^127\.|^10\.|^192\.168\./.test(url.hostname)) fail(`SERVICE_URL ${url.hostname} isn't a public address.`);
if (url.pathname !== "/" || url.search || url.hash) fail("SERVICE_URL is the origin only, without a path (e.g. https://api.yourdomain.com).");
process.env.SERVICE_URL = url.origin;

const node = process.execPath;
execFileSync(node, [join(root, "scripts/build.mjs")], { stdio: "inherit", env: process.env });

// The address really is in the built code, and no development address is left as the default.
const bundle = readFileSync(join(root, "dist/panel.js"), "utf8");
if (!bundle.includes(JSON.stringify(url.origin))) fail("The service address didn't make it into the build.");
if (bundle.includes("api.netras.example")) fail("The build still contains the placeholder service address.");

execFileSync(node, [join(root, "scripts/zip.mjs")], { stdio: "inherit" });
const { version } = JSON.parse(readFileSync(join(root, "dist/manifest.json"), "utf8"));
const zip = join(root, `netras-spider-${version}.zip`);
const sha = createHash("sha256").update(readFileSync(zip)).digest("hex");
console.log(`\n✔ Release ${version} for ${url.origin}\n  ${zip}\n  sha256 ${sha}\n  Upload this zip to each store. Bump "version" in manifest.json before the next upload.`);
