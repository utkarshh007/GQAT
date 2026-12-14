// Builds the unpacked extension into dist/: bundles the worker and the panel with esbuild, copies static files.
// --firefox builds the Firefox edition into dist-firefox/ (manifest.firefox.json; scans run through the SpiderNetra
// Bridge, see bridge/).
import { build, context } from "esbuild";
import { cpSync, mkdirSync, rmSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const firefox = process.argv.includes("--firefox");
const dist = join(root, firefox ? "dist-firefox" : "dist");
const watch = process.argv.includes("--watch");
// The service address baked into this build (see BUILT_IN_SERVICE_URL); unset means the local development server.
const serviceUrl = process.env.SERVICE_URL ?? "";

function copyStatic() {
  mkdirSync(join(dist, "icons"), { recursive: true });
  cpSync(join(root, firefox ? "manifest.firefox.json" : "manifest.json"), join(dist, "manifest.json"));
  cpSync(join(root, "src/panel/panel.html"), join(dist, "panel.html"));
  cpSync(join(root, "src/panel/panel.css"), join(dist, "panel.css"));
  // Firefox saves PDFs from this page (tabs.saveAsPDF); Chrome prints in a debugger tab and does not need it.
  if (firefox) cpSync(join(root, "src/panel/print.html"), join(dist, "print.html"));
  if (!existsSync(join(root, "icons/icon-128.png"))) throw new Error("icons missing: run npm run icons");
  cpSync(join(root, "icons"), join(dist, "icons"), { recursive: true });
}

const options = {
  entryPoints: {
    background: join(root, "src/background.ts"),
    panel: join(root, "src/panel/panel.ts"),
    ...(firefox ? { print: join(root, "src/panel/print.ts") } : {}),
  },
  outdir: dist,
  bundle: true,
  format: "iife",
  target: firefox ? "firefox142" : "chrome116",
  // Firefox: drop the branches behind __FIREFOX__ (Chrome-only APIs that add-on review would flag); names and
  // whitespace stay readable.
  minifySyntax: firefox,
  // Firefox: the promise-based browser.* namespace stands in for chrome.*.
  ...(firefox ? { banner: { js: "if (typeof browser !== \"undefined\") globalThis.chrome = browser;" } } : {}),
  sourcemap: watch ? "inline" : false,
  legalComments: "none",
  define: { __SERVICE_URL__: JSON.stringify(serviceUrl), __FIREFOX__: String(firefox) },
  logLevel: "info",
  plugins: [{ name: "static", setup(b) { b.onEnd(() => copyStatic()); } }],
};

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });
if (watch) {
  const ctx = await context(options);
  await ctx.watch();
  console.log("watching for changes…");
} else {
  await build(options);
}
