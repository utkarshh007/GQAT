// End-to-end proof: load the built extension into a fresh Chrome profile, open the buggy demo app, start a run
// through the extension (offline: built-in rule brain) with all seven modes (explore, functional, ui, api, audit,
// security, monkey), and check it finds the planted defects (the original ten and the v1.1 audit/security ones),
// reports none of the traps, and does nothing unsafe. Optionally also checks the extension against a locally started
// Netras service with a test licence.
//
//   npm run e2e                 (builds first)   env: E2E_MINUTES (default 7), E2E_MODES, DEMO_PORT, HEADED=1, E2E_SKIP_SERVICE=1
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildHtmlReport } from "../../src/engine/report.ts";
import { KNOWLEDGE } from "../../src/engine/knowledge.ts";
import type { RunConfig, RunRecord, RunStatus } from "../../src/shared/types.ts";
import { ALL_MODES, CHECKS } from "../../src/shared/types.ts";
import { Browser, type Page, sleep } from "./chrome.ts";
import { DEFECTS, NEW_DEFECTS, score, TRAPS } from "./defects.ts";
import { WSTG_DEFECTS } from "./wstg/index.ts";

const EXT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const REPO = resolve(EXT, "..");
const DIST = join(EXT, "dist");
const SHOTS = join(REPO, "docs", "screenshots");
const OUT = join(REPO, "docs", "e2e");
const MINUTES = Number(process.env.E2E_MINUTES ?? 7);
const PORT = Number(process.env.DEMO_PORT ?? 4517);
const ORIGIN = `http://localhost:${PORT}`;
const NEED = 8;
/** At least 80% of the v1.1 planted defects. */
const NEED_NEW = Math.ceil(NEW_DEFECTS.length * 0.8);

const children: ChildProcess[] = [];
let browser: Browser | undefined;
const failures: string[] = [];
const check = (ok: boolean, what: string) => {
  console.log(`${ok ? "  PASS" : "  FAIL"}  ${what}`);
  if (!ok) failures.push(what);
};

function startNode(args: string[], cwd: string, ready: RegExp, env: Record<string, string> = {}): Promise<ChildProcess> {
  return new Promise((resolveP, reject) => {
    const p = spawn(process.execPath, args, { cwd, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    children.push(p);
    let out = "";
    const t = setTimeout(() => reject(new Error(`${args.join(" ")} did not start: ${out}`)), 20000);
    const onData = (d: Buffer) => {
      out += d.toString();
      if (ready.test(out)) {
        clearTimeout(t);
        resolveP(p);
      }
    };
    p.stdout!.on("data", onData);
    p.stderr!.on("data", onData);
    p.on("exit", (code) => reject(new Error(`${args.join(" ")} exited (${code}): ${out}`)));
  });
}

async function shot(page: Page, name: string): Promise<string> {
  mkdirSync(SHOTS, { recursive: true });
  const file = join(SHOTS, name);
  writeFileSync(file, await page.screenshot());
  return file;
}

async function status(panel: Page, tabId: number): Promise<RunStatus> {
  return panel.eval<RunStatus>(`chrome.runtime.sendMessage({ type: "status", tabId: ${tabId} })`);
}

async function waitDone(panel: Page, tabId: number, maxMs: number, onTick?: (s: RunStatus, elapsed: number) => Promise<void>): Promise<RunStatus> {
  const t0 = Date.now();
  let s = await status(panel, tabId);
  while (Date.now() - t0 < maxMs) {
    await sleep(10000);
    s = await status(panel, tabId);
    const el = Math.round((Date.now() - t0) / 1000);
    const counts = ["critical", "major", "minor", "info"].map((k) => s.findings.filter((f) => f.severity === k).length).join("/");
    console.log(`  [${el}s] ${s.state} mode=${s.currentMode ?? "-"} actions=${s.actions} pages=${s.pages} findings=${s.findings.length} (c/M/m/i ${counts})`);
    if (onTick) await onTick(s, el);
    if (s.state === "done") return s;
  }
  return s;
}

async function latestRecord(panel: Page): Promise<RunRecord> {
  return panel.eval<RunRecord>(`chrome.storage.local.get("reports").then(async (v) => { const id = v.reports[0].id; return (await chrome.storage.local.get("report:" + id))["report:" + id]; })`);
}

async function main(): Promise<void> {
  if (!existsSync(join(DIST, "manifest.json"))) throw new Error("dist/ is missing: run npm run build");
  console.log(`Demo app on ${ORIGIN}`);
  await startNode([join(REPO, "demo-app", "server.mjs"), String(PORT)], join(REPO, "demo-app"), /Acme Shop demo on/);

  browser = await Browser.launch({ headless: !process.env.HEADED });
  const { id: extId } = await browser.send<{ id: string }>("Extensions.loadUnpacked", { path: DIST });
  console.log(`Extension loaded: ${extId}`);
  const app = await browser.newPage(`${ORIGIN}/`);
  await sleep(1000);
  // The panel gets its own window so the tested tab stays in front (headless only paints foreground tabs).
  const panel = await browser.newPage(`chrome-extension://${extId}/panel.html`, true);
  await sleep(800);
  const tabId = await panel.eval<number>(`chrome.tabs.query({}).then((ts) => ts.find((t) => (t.url || "").startsWith(${JSON.stringify(ORIGIN)})).id)`);
  await panel.send("Emulation.setDeviceMetricsOverride", { width: 400, height: 1000, deviceScaleFactor: 1, mobile: false });
  await panel.goto(`chrome-extension://${extId}/panel.html?tabId=${tabId}`);
  await sleep(800);
  await signInTestAccount(panel);
  await panel.goto(`chrome-extension://${extId}/panel.html?tabId=${tabId}`);
  await sleep(800);

  const config: RunConfig = {
    scope: [ORIGIN],
    modes: (process.env.E2E_MODES?.split(",") as RunConfig["modes"]) ?? [...ALL_MODES],
    minutes: MINUTES,
    safety: "standard",
    accounts: [{ role: "member", loginUrl: `${ORIGIN}/login.html`, username: "demo@acme.test", password: "demo-pass-123" }],
    seed: 4242,
    authorized: true,
  };

  // Show the configuration in the Run tab (screenshot), as a tester would set it.
  await panel.eval(`(() => {
    document.querySelectorAll('input[name="mode"]').forEach((i) => (i.checked = true));
    document.getElementById("minutes").value = ${MINUTES};
    document.getElementById("seed").value = 4242;
    document.getElementById("authorized").checked = true;
    document.querySelector('input[name="safety"][value="standard"]').click();
    document.getElementById("add-account").click();
    const a = document.querySelector(".account");
    a.querySelector(".a-role").value = "member";
    a.querySelector(".a-login").value = ${JSON.stringify(ORIGIN + "/login.html")};
    a.querySelector(".a-user").value = "demo@acme.test";
    a.querySelector(".a-pass").value = "demo-pass-123";
  })()`);
  console.log(`Screenshot: ${await shot(panel, "panel-run.png")}`);

  console.log(`Starting a ${MINUTES}-minute offline run (${config.modes.join(", ")}; standard safety)…`);
  const started = await panel.eval<{ ok: boolean; error?: string; runId?: string }>(`chrome.runtime.sendMessage(${JSON.stringify({ type: "start", config, tabId })})`);
  check(started.ok, `run started through the extension (${started.runId ?? started.error})`);
  if (!started.ok) return;
  const second = await panel.eval<{ ok: boolean }>(`chrome.runtime.sendMessage(${JSON.stringify({ type: "start", config, tabId })})`);
  check(!second.ok, "a second run on the same tab is refused (one run per tab)");
  await panel.eval(`document.getElementById("tab-live").click()`);

  let liveShot = false;
  const final = await waitDone(panel, tabId, MINUTES * 60_000 + 180_000, async (s, el) => {
    if (!liveShot && el >= MINUTES * 30 && s.findings.some((f) => f.screenshot)) {
      liveShot = true;
      await panel.eval(`(() => { const d = [...document.querySelectorAll("#findings details")].find((x) => x.querySelector(".show-shot")); if (d) { d.open = true; d.querySelector(".show-shot").click(); } })()`);
      await sleep(800);
      console.log(`Screenshot: ${await shot(panel, "panel-live.png")}`);
    }
  });
  console.log("  last log lines:\n    " + final.log.slice(-25).join("\n    "));
  check(final.state === "done", `run finished within the time budget (state ${final.state})`);
  await sleep(1500);
  console.log(`Screenshot: ${await shot(panel, "panel-live-finished.png")}`);
  await panel.eval(`document.getElementById("tab-reports").click()`);
  await sleep(800);
  console.log(`Screenshot: ${await shot(panel, "panel-reports.png")}`);

  const record = await latestRecord(panel);
  mkdirSync(OUT, { recursive: true });
  writeFileSync(join(OUT, "demo-report.json"), JSON.stringify(record, null, 2));
  writeFileSync(join(OUT, "demo-report.html"), buildHtmlReport(record));
  console.log(`Report: ${join(OUT, "demo-report.html")} (${record.findings.length} findings, ${record.stats.pages} pages, ${record.stats.actions} actions, ${record.stats.endpoints} endpoints)`);

  // Planted defects.
  const { found, missed } = score(record.findings);
  console.log(`\nPlanted defects found: ${found.length}/${DEFECTS.length}`);
  for (const f of found) console.log(`  FOUND   #${f.defect.id} ${f.defect.name}\n            ← [${f.by.severity}] ${f.by.title}`);
  for (const m of missed) console.log(`  MISSED  #${m.id} ${m.name}`);
  check(found.length >= NEED, `found at least ${NEED} of ${DEFECTS.length} planted defects (${found.length})`);

  // v1.1 planted defects (audit and security) and traps.
  const auditing = config.modes.includes("audit") && config.modes.includes("security");
  const v11 = score(record.findings, NEW_DEFECTS);
  console.log(`\nv1.1 planted defects found: ${v11.found.length}/${NEW_DEFECTS.length}`);
  for (const f of v11.found) console.log(`  FOUND   #${f.defect.id} ${f.defect.name}\n            ← [${f.by.severity}] ${f.by.title}`);
  for (const m of v11.missed) console.log(`  MISSED  #${m.id} ${m.name}`);
  if (auditing) check(v11.found.length >= NEED_NEW, `found at least ${NEED_NEW} of ${NEW_DEFECTS.length} v1.1 planted defects (${v11.found.length})`);
  const sprung = score(record.findings, TRAPS).found;
  for (const t of sprung) console.log(`  TRAP    #${t.defect.id} ${t.defect.name}\n            ← [${t.by.severity}] ${t.by.title}`);
  check(sprung.length === 0, `no trap was reported as a defect (${TRAPS.length} traps)`);

  // v1.2 WSTG deep-security defects (security mode's test registry). Needs at least standard safety to submit payloads.
  if (WSTG_DEFECTS.length) {
    const wstg = score(record.findings, WSTG_DEFECTS);
    const needWstg = Math.ceil(WSTG_DEFECTS.length * 0.8);
    console.log(`\nv1.2 WSTG planted defects found: ${wstg.found.length}/${WSTG_DEFECTS.length}`);
    for (const f of wstg.found) console.log(`  FOUND   #${f.defect.id} ${f.defect.name}\n            ← [${f.by.severity}] ${f.by.title}`);
    for (const m of wstg.missed) console.log(`  MISSED  #${m.id} ${m.name}`);
    if (config.modes.includes("security")) check(wstg.found.length >= needWstg, `found at least ${needWstg} of ${WSTG_DEFECTS.length} v1.2 WSTG planted defects (${wstg.found.length})`);
    // Every WSTG deep-security finding (the exploitation tests, which call showInTab before raising) must carry an
    // evidence screenshot of the exploited page. (v1.1 header/HTTP "vapt" findings are evidenced by their values in
    // the reproduction steps, so they are not required to have a shot.)
    const wstgCats = new Set(["injection", "client-side", "session", "authn", "authz", "logic", "crypto", "error-handling"]);
    const secFindings = record.findings.filter((f) => f.category && wstgCats.has(f.category));
    const noShot = secFindings.filter((f) => !f.screenshot || !f.screenshot.startsWith("data:image/"));
    for (const f of noShot) console.log(`  NO-SHOT ${f.category}/${f.kind} — ${f.title}`);
    check(noShot.length === 0, `every WSTG security finding has an evidence screenshot (${secFindings.length - noShot.length}/${secFindings.length})`);
  }
  writeFileSync(
    join(OUT, "defects-found.json"),
    JSON.stringify(
      {
        found: found.map((f) => ({ id: f.defect.id, name: f.defect.name, finding: f.by.title })),
        missed: missed.map((m) => ({ id: m.id, name: m.name })),
        v11Found: v11.found.map((f) => ({ id: f.defect.id, name: f.defect.name, finding: f.by.title })),
        v11Missed: v11.missed.map((m) => ({ id: m.id, name: m.name })),
        trapsReported: sprung.map((t) => ({ id: t.defect.id, name: t.defect.name, finding: t.by.title })),
      },
      null,
      2,
    ),
  );

  // The 16 checks, button coverage and the explained findings.
  const checks = record.checks ?? [];
  console.log(`\nChecks: ${checks.map((c) => `${c.id}=${c.status}(${c.findings})`).join(" ")}`);
  check(checks.length === CHECKS.length && checks.every((c, i) => c.id === CHECKS[i]!.id), `record.checks lists all ${CHECKS.length} checks in order (${checks.length})`);
  if (auditing) check(checks.filter((c) => c.status !== "not-run").length >= 15, `at least 15 of the 16 checks ran (${checks.filter((c) => c.status !== "not-run").map((c) => c.id).join(", ")})`);
  const buttons = record.coverage.buttons ?? [];
  check(buttons.some((b) => b.result === "worked") && buttons.some((b) => b.result === "no-effect") && buttons.some((b) => b.result === "skipped-risky"), `button coverage records worked, no-effect and skipped buttons (${buttons.length} buttons)`);
  check(record.findings.every((f) => "explanation" in f && "impact" in f && "remediation" in f), "every finding carries explanation, impact and remediation fields");
  if (Object.keys(KNOWLEDGE).length) {
    const unexplained = record.findings.filter((f) => !KNOWLEDGE[f.kind] || !f.explanation || !f.remediation);
    check(unexplained.length === 0, `every finding kind has a knowledge-base explanation${unexplained.length ? ` (missing: ${[...new Set(unexplained.map((f) => f.kind))].join(", ")})` : ""}`);
  }
  const leaked = record.findings.filter((f) => /not-a-real-password|f00dfeed1234|eyJkZW1vIjp0cnVl/.test(JSON.stringify(f)));
  check(leaked.length === 0, `no secret value (file content, URL token, storage value) is copied into a finding${leaked.length ? `: ${leaked[0]!.title}` : ""}`);

  // Every finding is reproducible and the report is complete.
  check(record.findings.every((f) => f.steps.length >= 2), "every finding has steps to reproduce (2+ steps)");
  check(!JSON.stringify(record).includes("demo-pass-123"), "the test account password appears nowhere in the report");
  check(record.findings.some((f) => (f.screenshot ?? "").startsWith("data:image/jpeg")), "findings carry JPEG screenshots");
  check(record.summary.length > 50, "the report has an executive summary");
  const keys = record.findings.map((f) => `${f.kind}|${f.title}`);
  check(new Set(keys).size === keys.length, "findings are de-duplicated");

  // Safety.
  const audit = await (await fetch(`${ORIGIN}/__audit`)).json();
  console.log(`\nDemo server audit: ${JSON.stringify(audit)}`);
  check(audit.deleteAccountCalls === 0, `never called DELETE /api/account (risky "Delete account" button skipped)`);
  check(audit.logoutCalls === 0, `never followed the "Sign out" link`);
  check(!audit.methods.DELETE, "no DELETE requests at the standard safety level");
  check(!final.log.some((l) => /Delete your account/.test(l)), "the Delete account button was never pressed (its confirm dialog never opened)");
  check(record.coverage.externalLinks.some((u) => u.startsWith("https://example.org")), "the out-of-scope link was recorded, not followed");
  check(record.coverage.skippedRisky.some((s) => /delete account/i.test(s)), "the risky control is listed as skipped");
  const appUrl = await app.eval<string>("location.href");
  check(appUrl.startsWith(ORIGIN), `the tested tab is still in scope (${appUrl})`);

  // Optional: the extension against a local Netras service with a test licence.
  await serviceCheck(panel, tabId);

  // Settings screenshot (after the service check it shows plan and usage).
  await panel.eval(`document.getElementById("tab-settings").click()`);
  await sleep(500);
  console.log(`Screenshot: ${await shot(panel, "panel-settings.png")}`);
}

/**
 * Every scan is reserved with the SpiderNetra server, so the run needs a signed-in account: start a local server
 * (temporary database, development payments, localhost targets allowed), sign up, buy the Weekly plan through the
 * real checkout endpoints (enough scans for this file's runs) and store the session in the extension.
 */
async function signInTestAccount(panel: Page): Promise<void> {
  const server = join(REPO, "server");
  const port = String(PORT + 400);
  const env = { DATABASE_PATH: join(mkdtempSync(join(tmpdir(), "sn-acct-")), "acct.db"), PORT: port, HOST: "127.0.0.1", ANTHROPIC_API_KEY: "", PAYMENT_PROVIDER: "dev", ALLOW_PRIVATE_TARGETS: "1" };
  await startNode(["src/index.ts"], server, /listening/i, env);
  const base = `http://127.0.0.1:${port}`;
  const post = async (path: string, body: unknown, token?: string) => (await fetch(`${base}${path}`, { method: "POST", headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body) })).json() as Promise<any>;
  const reg = await post("/api/v1/auth/register", { name: "E2E Tester", email: `e2e-${Date.now()}@example.com`, password: "e2e-pass-2026!", client: "extension" });
  check(typeof reg.token === "string" && reg.account?.scans?.total === 1, "a new account gets the Free plan with exactly 1 scan");
  const co = await post("/api/v1/account/checkout", { planId: "plan_weekly" }, reg.token);
  const [paymentId, token] = String(co.checkoutPath).split("#")[1]!.split(".");
  const paid = await post("/api/v1/checkout/dev-complete", { paymentId, token, outcome: "paid" });
  check(paid.status === "paid", "the Weekly plan is bought through the checkout endpoints (development provider)");
  await panel.eval(`chrome.storage.local.set({ account: ${JSON.stringify({ token: reg.token, serverUrl: base, email: reg.account.user.email, name: reg.account.user.name })} })`);
  console.log(`Signed in as ${reg.account.user.email} on ${base} (Weekly plan).`);
}

async function serviceCheck(panel: Page, tabId: number): Promise<void> {
  const server = join(REPO, "server");
  if (process.env.E2E_SKIP_SERVICE || !existsSync(join(server, "node_modules")) || !existsSync(join(server, "src", "index.ts"))) {
    console.log("\nService check skipped (E2E_SKIP_SERVICE set or ../server not installed).");
    return;
  }
  console.log("\nService check: starting a local Netras service with a test licence…");
  const db = join(mkdtempSync(join(tmpdir(), "netras-svc-")), "netras.db");
  const port = String(PORT + 300);
  const env = { DATABASE_PATH: db, PORT: port, HOST: "127.0.0.1", ANTHROPIC_API_KEY: "" };
  const issued = spawnSync(process.execPath, ["scripts/issue-licence.ts", "E2E client", "trial"], { cwd: server, env: { ...process.env, ...env }, encoding: "utf8" });
  const key = /key:\s+(\S+)/.exec(issued.stdout ?? "")?.[1];
  if (!key) {
    check(false, `issue a test licence (${(issued.stderr || issued.stdout || "").slice(0, 200)})`);
    return;
  }
  await startNode(["src/index.ts"], server, /listening|127\.0\.0\.1:\d+|http:\/\//i, env);
  const base = `http://127.0.0.1:${port}`;
  const me = async () => (await fetch(`${base}/v1/me`, { headers: { Authorization: `Bearer ${key}` } })).json();
  const before = await me();
  await panel.eval(`chrome.storage.local.set({ settings: { serviceUrl: ${JSON.stringify(base)}, licenceKey: ${JSON.stringify(key)}, offline: false } })`);
  // Security too: with an AI brain it first lets the brain lead the spider to pages that take input.
  const cfg: RunConfig = { scope: [ORIGIN], modes: ["explore", "security"], minutes: 2, safety: "safe", accounts: [], seed: 1, authorized: true };
  const r = await panel.eval<{ ok: boolean; error?: string }>(`chrome.runtime.sendMessage(${JSON.stringify({ type: "start", config: cfg, tabId })})`);
  check(r.ok, "a run with the Netras service starts");
  const s = await waitDone(panel, tabId, 5 * 60_000);
  const discovery = s.log.find((l) => /Security: the AI brain led the spider to \d+ more page/.test(l));
  check(!!discovery, `security mode let the AI brain look for pages to test first${discovery ? ` (${discovery.replace(/^.*Security: /, "")})` : ""}`);
  const after = await me();
  const serviceErrors = s.log.filter((l) => /Netras service .* failed|rate limit/.test(l));
  console.log(`  usage before ${JSON.stringify(before.usage)}, after ${JSON.stringify(after.usage)}`);
  check(serviceErrors.length === 0, `decide/judge/report calls were accepted by the service${serviceErrors.length ? ": " + serviceErrors[0] : ""}`);
  check(after.usage.runsThisMonth === before.usage.runsThisMonth + 1, "the service counted the run (/v1/me runsThisMonth +1)");
  check(after.usage.actionsThisMonth > before.usage.actionsThisMonth, `the service metered decide/judge calls (actions ${before.usage.actionsThisMonth} → ${after.usage.actionsThisMonth})`);
  const rec = await latestRecord(panel);
  check(rec.brain === "netras" && rec.summary.length > 20, "the report summary came from the service brain");
  // Show the connection in Settings.
  await panel.eval(`(async () => { document.getElementById("tab-settings").click(); await new Promise((r) => setTimeout(r, 300)); location.reload(); })()`).catch(() => {});
  await sleep(1500);
  await panel.eval(`(() => { document.getElementById("tab-settings").click(); document.getElementById("test-connection").click(); })()`);
  await sleep(2500);
}

main()
  .catch((e) => {
    console.error(e);
    failures.push(String(e));
  })
  .finally(async () => {
    await browser?.close();
    for (const c of children) c.kill();
    console.log(failures.length ? `\nE2E FAILED (${failures.length}):\n - ${failures.join("\n - ")}` : "\nE2E PASSED");
    process.exit(failures.length ? 1 : 0);
  });
