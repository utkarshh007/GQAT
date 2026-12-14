// Side panel UI: configure and start a run, watch it live, download past reports, settings.
import { GoatStage } from "./goatstage.ts";
import { initAccount, refreshAccount, showUpgrade, signOut } from "./accountview.ts";
import { CLAUDE_MODELS, DEFAULT_CLAUDE_MODEL, explainAnthropicError, testAnthropicKey } from "../engine/claude.ts";
import { CATEGORY_NAMES, categoryOf, knowledgeFor } from "../engine/knowledge.ts";
import { buildHtmlReport, modeName, reportFileName, richText } from "../engine/report.ts";
import { isProductionLike, normalizeScope, parseScopeEntry, permissionPatterns } from "../engine/scope.ts";
import type { Account, ActiveRun, BackgroundBroadcast, Finding, Mode, PanelMessage, PdfReply, ReportIndexEntry, RunConfig, RunRecord, RunStatus, SafetyLevel, Settings, StartReply, SurfacePage, SurfaceSource, SurfaceStatus } from "../shared/types.ts";
import { ALL_MODES, DEFAULT_SETTINGS, normalizeSettings, SEVERITIES } from "../shared/types.ts";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
/** The time budget a tester can choose: 15 minutes to 3 hours. */
const MIN_MINUTES = 15;
const MAX_MINUTES = 180;
/**
 * Puts markup built from escaped values (esc) into an element: parsed by DOMParser into inert nodes, so it never runs
 * scripts, and without assigning innerHTML (which add-on stores flag for any dynamic value).
 */
function setHtml(el: Element, html: string): void {
  el.replaceChildren(...new DOMParser().parseFromString(html, "text/html").body.childNodes);
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

let tabId: number | undefined;
let tabOrigin = "";
let status: RunStatus = { state: "idle", actions: 0, pages: 0, findings: [], log: [] };
const openFindings = new Set<string>();
const openMore = new Set<string>(); // findings whose "Impact and how to fix" part is expanded
const shots = new Map<string, string>();

function send<T>(msg: PanelMessage): Promise<T> {
  return chrome.runtime.sendMessage(msg) as Promise<T>;
}

// ---------- tabs ----------

const TABS = ["run", "live", "reports", "settings"] as const;
type TabName = (typeof TABS)[number];
function showTab(name: TabName, focus = false): void {
  for (const t of TABS) {
    const btn = $(`tab-${t}`);
    const on = t === name;
    btn.setAttribute("aria-selected", String(on));
    btn.tabIndex = on ? 0 : -1;
    $(`view-${t}`).hidden = !on;
    if (on && focus) btn.focus();
  }
  if (name === "reports") void renderReports();
}
for (const t of TABS) $(`tab-${t}`).addEventListener("click", () => showTab(t));
document.querySelector(".tabs")!.addEventListener("keydown", (e) => {
  const ke = e as KeyboardEvent;
  const cur = TABS.findIndex((t) => $(`tab-${t}`).getAttribute("aria-selected") === "true");
  if (ke.key === "ArrowRight") showTab(TABS[(cur + 1) % TABS.length]!, true);
  else if (ke.key === "ArrowLeft") showTab(TABS[(cur + TABS.length - 1) % TABS.length]!, true);
});

// ---------- run form ----------

function addAccount(a?: Partial<Account>): void {
  const tpl = $("account-tpl") as HTMLTemplateElement;
  const node = tpl.content.firstElementChild!.cloneNode(true) as HTMLElement;
  (node.querySelector(".a-role") as HTMLInputElement).value = a?.role ?? "";
  // The site itself by default: GQAT finds the sign-in page from there (sites use /login, /sign-in, /auth/…).
  (node.querySelector(".a-login") as HTMLInputElement).value = a?.loginUrl ?? tabOrigin ?? "";
  (node.querySelector(".a-user") as HTMLInputElement).value = a?.username ?? "";
  (node.querySelector(".a-pass") as HTMLInputElement).value = a?.password ?? "";
  node.querySelector(".a-remove")!.addEventListener("click", () => node.remove());
  $("accounts").appendChild(node);
}
$("add-account").addEventListener("click", () => addAccount());

function readConfig(): RunConfig {
  const scope = normalizeScope(($("scope") as HTMLTextAreaElement).value.split(/[\n,]+/));
  const modes = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="mode"]:checked')).map((i) => i.value as Mode);
  const safety = (document.querySelector<HTMLInputElement>('input[name="safety"]:checked')?.value ?? "safe") as SafetyLevel;
  const accounts: Account[] = Array.from(document.querySelectorAll(".account"))
    .map((n) => ({
      role: (n.querySelector(".a-role") as HTMLInputElement).value.trim() || "user",
      loginUrl: (n.querySelector(".a-login") as HTMLInputElement).value.trim(),
      username: (n.querySelector(".a-user") as HTMLInputElement).value.trim(),
      password: (n.querySelector(".a-pass") as HTMLInputElement).value,
    }))
    .filter((a) => a.username && a.loginUrl);
  const seedRaw = ($("seed") as HTMLInputElement).value;
  const preparedFor = ($("prepared-for") as HTMLInputElement).value.trim().slice(0, 120);
  return {
    scope,
    modes,
    minutes: Number(($("minutes") as HTMLInputElement).value) || MIN_MINUTES,
    safety,
    accounts,
    seed: seedRaw ? Number(seedRaw) : Math.floor(Math.random() * 1e6),
    showSpider: ($("show-spider") as HTMLInputElement).checked,
    reviewMap: ($("review-map") as HTMLInputElement).checked,
    ...(preparedFor ? { preparedFor } : {}),
  };
}

function refreshWarnings(): void {
  const scope = normalizeScope(($("scope") as HTMLTextAreaElement).value.split(/[\n,]+/));
  $("prod-warning").hidden = !isProductionLike(scope);
  const safety = document.querySelector<HTMLInputElement>('input[name="safety"]:checked')?.value;
  $("full-confirm").hidden = safety !== "full";
  $("full-origin").textContent = scope[0] ?? "(scope)";
}
$("scope").addEventListener("input", refreshWarnings);
document.querySelectorAll('input[name="safety"]').forEach((r) => r.addEventListener("change", refreshWarnings));

function runError(msg: string): void {
  const el = $("run-error");
  el.textContent = msg;
  el.hidden = !msg;
}

$("run-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  runError("");
  const cfg = readConfig();
  if (!cfg.scope.length) return runError("Enter at least one valid origin, for example https://staging.example.com.");
  if (!cfg.modes.length) return runError("Choose at least one test mode.");
  if (!(cfg.minutes >= MIN_MINUTES && cfg.minutes <= MAX_MINUTES)) return runError(`The time budget must be between ${MIN_MINUTES} minutes and 3 hours (${MAX_MINUTES} minutes).`);
  if (cfg.safety === "full" && ($("full-confirm-input") as HTMLInputElement).value.trim() !== cfg.scope[0]) {
    return runError(`Type ${cfg.scope[0]} exactly to confirm the full safety level.`);
  }
  for (const a of cfg.accounts) if (!parseScopeEntry(a.loginUrl)) return runError(`The login URL for "${a.role}" is not a valid URL.`);
  // Passwords are forgotten when the browser closes; without one GQAT would sign in with an empty password.
  for (const a of cfg.accounts) if (!a.password) return runError(`Enter the password for the "${a.role}" test account (${a.username}). Passwords are not kept after the browser closes.`);
  if (!($("authorized") as HTMLInputElement).checked) return runError("Confirm that you own this site or have permission to test it.");
  cfg.authorized = true;
  // Host access for the scope only, asked at the moment of use (this handler runs in the click's user gesture).
  try {
    const granted = await chrome.permissions.request({ origins: permissionPatterns(cfg.scope) });
    if (!granted) return runError("GQAT needs permission for the scope's sites to test them.");
  } catch (err) {
    return runError(`Permission request failed: ${(err as Error).message}`);
  }
  await saveLastConfig(cfg);
  const r = await send<StartReply>({ type: "start", config: cfg, tabId });
  if (!r.ok) {
    runError(r.error);
    if (r.code === "signed_out") await signOut(false);
    else if (r.code === "quota_exhausted" || r.code === "subscription_inactive") await showUpgrade(r.code);
    void refreshAccount();
    return;
  }
  void refreshAccount();
  openFindings.clear();
  openMore.clear();
  shots.clear();
  showTab("live");
  await pollStatus();
});

async function stopRun(): Promise<void> {
  await send({ type: "stop", tabId });
  await pollStatus();
}
$("stop").addEventListener("click", stopRun);
$("stop-live").addEventListener("click", stopRun);

const accountKey = (a: Pick<Account, "loginUrl" | "username">) => `${a.loginUrl}|${a.username}`;

async function saveLastConfig(cfg: RunConfig): Promise<void> {
  // Passwords never touch disk: the saved settings keep accounts without them, and the passwords stay in session
  // storage (memory only, extension pages only), so they are gone when the browser closes.
  // knownModes: the modes this version offered, so modes added later keep their default (checked) state.
  const accounts = cfg.accounts.map((a) => ({ role: a.role, loginUrl: a.loginUrl, username: a.username, password: "" }));
  await chrome.storage.local.set({ lastConfig: { ...cfg, accounts, knownModes: ALL_MODES } });
  await chrome.storage.session.set({ accountPasswords: Object.fromEntries(cfg.accounts.map((a) => [accountKey(a), a.password])) });
}

async function loadLastConfig(): Promise<void> {
  const { lastConfig } = (await chrome.storage.local.get("lastConfig")) as { lastConfig?: RunConfig & { knownModes?: Mode[] } };
  // Older versions saved passwords to disk: remove them.
  if (lastConfig?.accounts.some((a) => a.password)) {
    lastConfig.accounts = lastConfig.accounts.map((a) => ({ ...a, password: "" }));
    await chrome.storage.local.set({ lastConfig });
  }
  const { accountPasswords = {} } = (await chrome.storage.session.get("accountPasswords").catch(() => ({}))) as { accountPasswords?: Record<string, string> };
  if (lastConfig) lastConfig.accounts = lastConfig.accounts.map((a) => ({ ...a, password: accountPasswords[accountKey(a)] ?? "" }));
  const sameSite = lastConfig && tabOrigin && lastConfig.scope.some((s) => s.includes(new URL(tabOrigin).host));
  ($("scope") as HTMLTextAreaElement).value = sameSite ? lastConfig!.scope.join("\n") : tabOrigin;
  ($("seed") as HTMLInputElement).value = String(lastConfig?.seed ?? Math.floor(Math.random() * 1e6));
  ($("prepared-for") as HTMLInputElement).value = sameSite ? (lastConfig!.preparedFor ?? "") : "";
  if (lastConfig) {
    const known = new Set<string>(lastConfig.knownModes ?? ["explore", "functional", "ui", "monkey", "api"]);
    document.querySelectorAll<HTMLInputElement>('input[name="mode"]').forEach((i) => {
      if (known.has(i.value)) i.checked = lastConfig.modes.includes(i.value as Mode);
    });
    // A budget saved before the 15-minute minimum came in is brought into range.
    ($("minutes") as HTMLInputElement).value = String(Math.min(MAX_MINUTES, Math.max(MIN_MINUTES, Math.round(lastConfig.minutes) || MIN_MINUTES)));
    ($("show-spider") as HTMLInputElement).checked = lastConfig.showSpider !== false;
    ($("review-map") as HTMLInputElement).checked = lastConfig.reviewMap !== false;
    const s = document.querySelector<HTMLInputElement>(`input[name="safety"][value="${lastConfig.safety === "full" ? "safe" : lastConfig.safety}"]`);
    if (s) s.checked = true;
    if (sameSite) for (const a of lastConfig.accounts) addAccount(a);
  }
  refreshWarnings();
}

// ---------- live ----------

function fmtElapsed(): string {
  if (!status.startedAt) return "0:00";
  const s = Math.max(0, Math.round((Date.now() - Date.parse(status.startedAt)) / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}
let lastElapsed = "";

const spider = new GoatStage($("spider-stage"), $("spider-canvas") as HTMLCanvasElement, $("spider-caption"));

function renderStatus(): void {
  const st = status.state;
  spider.update(status);
  const pill = $("state-pill");
  pill.textContent =
    st === "running" && status.recon === "mapping" ? "Mapping" : st === "running" && status.recon === "review" ? "Review map" : st === "running" ? "Running" : st === "stopping" ? "Stopping" : st === "done" ? "Finished" : "Idle";
  pill.className = `pill pill-${st}`;
  $("s-state").textContent = pill.textContent;
  if (st === "running" || st === "stopping") lastElapsed = fmtElapsed();
  $("s-elapsed").textContent = st === "idle" ? "0:00" : lastElapsed || "–";
  $("s-actions").textContent = String(status.actions);
  $("s-pages").textContent = String(status.pages);
  $("s-mode").textContent = status.currentMode ? modeName(status.currentMode) : status.recon === "mapping" ? "Recon" : status.recon === "review" ? "Map review" : "–";
  renderMap();
  for (const s of SEVERITIES) $(`c-${s}`).textContent = String(status.findings.filter((f) => f.severity === s).length);
  const running = st === "running" || st === "stopping";
  $("start").hidden = running;
  $("stop").hidden = !running;
  $("stop-live").hidden = !running;
  $("scan-window-note").hidden = !(__FIREFOX__ && running);
  if (__FIREFOX__) $("run-footnote").textContent = "Firefox runs the scan in its own GQAT window (through the GQAT Bridge). Closing the sidebar does not stop the run.";
  const lc = $("live-count");
  lc.hidden = !status.findings.length;
  lc.textContent = String(status.findings.length);
  const log = $("log");
  const atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 20;
  log.textContent = status.log.join("\n");
  if (atBottom) log.scrollTop = log.scrollHeight;
  renderFindings();
}

function renderFindings(): void {
  const box = $("findings");
  if (!status.findings.length) {
    setHtml(box, '<p class="empty">No findings yet.</p>');
    return;
  }
  const html = status.findings
    .map((f) => {
      const shot = shots.get(f.id);
      const k = explain(f);
      return `<details class="${f.severity}" data-id="${esc(f.id)}"${openFindings.has(f.id) ? " open" : ""}>
  <summary><span class="badge badge-${f.severity}">${f.severity}</span><span class="t">${esc(f.title)}</span><span class="m">${esc(k.categoryName)}</span></summary>
  <div class="body">
    <p class="cat">${esc(k.categoryName)} · ${esc(modeName(f.mode))}</p>
    <p>${esc(f.detail)}</p>
    <p class="url">${esc(f.url)}</p>
    <div class="kb kb-mean"><b>What this means</b><p>${richText(k.explanation)}</p></div>
    <details class="more"${openMore.has(f.id) ? " open" : ""}><summary>Impact and how to fix</summary>
      <div class="kb kb-impact"><b>Impact</b><p>${richText(k.impact)}</p></div>
      <div class="kb kb-fix"><b>How to fix</b><p>${richText(k.remediation)}</p></div>
      ${k.references.length ? `<p class="refs">${k.references.map((u) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join("<br>")}</p>` : ""}
    </details>
    <b>Steps to reproduce</b>
    <ol>${f.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>
    ${shot ? `<img alt="Screenshot for: ${esc(f.title)}" src="${shot}">` : f.screenshot ? `<button type="button" class="btn btn-ghost btn-small show-shot">Show screenshot</button>` : ""}
  </div>
</details>`;
    })
    .join("");
  if (box.dataset.html !== html) {
    setHtml(box, html);
    box.dataset.html = html;
  }
}

/** The plain-language explanation for a finding: its own fields, else the knowledge base (older runs). */
function explain(f: Finding): { categoryName: string; explanation: string; impact: string; remediation: string; references: string[] } {
  const k = knowledgeFor(f.kind, f.mode);
  return {
    categoryName: CATEGORY_NAMES[categoryOf(f)] ?? "",
    explanation: f.explanation || k.explanation,
    impact: f.impact || k.impact,
    remediation: f.remediation || k.remediation,
    references: (f.references?.length ? f.references : k.references).filter((u) => /^https:\/\//.test(u)),
  };
}

$("findings").addEventListener("toggle", (e) => {
  const d = e.target as HTMLDetailsElement;
  if (d.classList.contains("more")) {
    const id = (d.parentElement?.closest("details[data-id]") as HTMLElement | null)?.dataset.id;
    if (id) (d.open ? openMore.add(id) : openMore.delete(id));
    return;
  }
  if (!d.dataset.id) return;
  if (d.open) openFindings.add(d.dataset.id);
  else openFindings.delete(d.dataset.id);
}, true);
$("findings").addEventListener("click", async (e) => {
  const btn = (e.target as HTMLElement).closest(".show-shot");
  if (!btn) return;
  const id = (btn.closest("details") as HTMLElement).dataset.id!;
  const f = status.findings.find((x) => x.id === id);
  if (f?.screenshot?.startsWith("data:")) shots.set(id, f.screenshot);
  else {
    const r = await send<{ screenshot: string | null }>({ type: "screenshot", tabId, findingId: id });
    if (r.screenshot) shots.set(id, r.screenshot);
  }
  renderFindings();
});

async function pollStatus(): Promise<void> {
  try {
    status = await send<RunStatus>({ type: "status", tabId });
    renderStatus();
  } catch {
    /* background starting */
  }
  await renderOtherRuns();
}

/**
 * Scans running in other tabs. The panel follows the tab you are looking at, so a scan started in another tab would
 * otherwise be out of sight with no way to stop it: show it on every view, with "Go to tab" and "Stop scan".
 */
async function renderOtherRuns(): Promise<void> {
  const list = await send<ActiveRun[]>({ type: "runs", tabId }).catch(() => [] as ActiveRun[]);
  const others = (Array.isArray(list) ? list : []).filter((r) => r.tabId !== tabId && (r.state === "running" || r.state === "stopping"));
  const box = $("other-runs");
  box.hidden = !others.length;
  box.replaceChildren();
  for (const r of others) {
    const item = document.createElement("div");
    item.className = "other-run";
    const head = document.createElement("p");
    const b = document.createElement("b");
    b.textContent = r.state === "stopping" ? "A scan is stopping in another tab" : "A scan is running in another tab";
    head.append(b, document.createElement("br"), document.createTextNode(r.title || r.url || `tab ${r.tabId}`));
    const actions = document.createElement("div");
    actions.className = "actions";
    const go = document.createElement("button");
    go.type = "button";
    go.className = "btn btn-ghost btn-small";
    go.textContent = "Go to tab";
    go.addEventListener("click", async () => {
      const t = await chrome.tabs.update(r.tabId, { active: true }).catch(() => undefined);
      if (t?.windowId !== undefined) await chrome.windows.update(t.windowId, { focused: true }).catch(() => {});
    });
    const stop = document.createElement("button");
    stop.type = "button";
    stop.className = "btn btn-ghost btn-danger btn-small";
    stop.textContent = r.state === "stopping" ? "Stopping…" : "Stop scan";
    stop.disabled = r.state === "stopping";
    stop.addEventListener("click", async () => {
      stop.disabled = true;
      stop.textContent = "Stopping…";
      await send({ type: "stop", tabId: r.tabId });
      await renderOtherRuns();
    });
    actions.append(go, stop);
    item.append(head, actions);
    box.append(item);
  }
}

let otherRunsShown = "";
chrome.runtime.onMessage.addListener((msg: BackgroundBroadcast) => {
  // A scan in another tab started, changed state or ended: refresh its banner (only when its state changes).
  if (msg?.type === "update" && msg.tabId !== tabId) {
    const key = `${msg.tabId}:${msg.status.state}`;
    if (key !== otherRunsShown) {
      otherRunsShown = key;
      void renderOtherRuns().then(() => (msg.status.state === "done" ? refreshAccount() : undefined));
    }
  }
  if (msg?.type === "update" && msg.tabId === tabId) {
    const wasRunning = status.state === "running" || status.state === "stopping";
    status = msg.status;
    renderStatus();
    if (wasRunning && status.state === "done") {
      void renderReports();
      void refreshAccount();
    }
  }
});
setInterval(() => {
  if (status.state === "running" || status.state === "stopping") $("s-elapsed").textContent = fmtElapsed();
}, 1000);

// ---------- reports ----------

async function getRecord(id: string): Promise<RunRecord | undefined> {
  return (await chrome.storage.local.get("report:" + id))["report:" + id] as RunRecord | undefined;
}

function download(name: string, type: string, content: BlobPart): void {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

async function renderReports(): Promise<void> {
  const { reports = [] } = (await chrome.storage.local.get("reports")) as { reports?: ReportIndexEntry[] };
  const box = $("reports");
  $("reports-bar").hidden = !reports.length;
  $("reports-count").textContent = `${reports.length} saved report${reports.length === 1 ? "" : "s"}`;
  if (!reports.length) {
    setHtml(box, '<p class="empty">No reports yet. Finished runs appear here.</p>');
    return;
  }
  setHtml(box, reports
    .map(
      (r) => `<div class="report" data-id="${esc(r.id)}">
  <div class="when">${esc(new Date(r.startedAt).toLocaleString())}</div>
  <div class="scope">${esc(r.scope.join(", "))} · ${r.modes.map((m) => esc(modeName(m))).join(", ")}</div>
  <div class="counts">${SEVERITIES.map((s) => `<span><b class="badge-${s}">${r.counts[s]}</b> ${s}</span>`).join("")}</div>
  <div class="actions"><button type="button" class="btn btn-ghost btn-small" data-act="html">Download HTML</button><button type="button" class="btn btn-ghost btn-small" data-act="pdf">Download PDF</button><button type="button" class="btn btn-ghost btn-small" data-act="delete" aria-label="Delete report from ${esc(new Date(r.startedAt).toLocaleString())}">Delete</button></div>
</div>`,
    )
    .join(""));
}

$("reports").addEventListener("click", async (e) => {
  const btn = (e.target as HTMLElement).closest("button[data-act]") as HTMLButtonElement | null;
  if (!btn) return;
  const id = (btn.closest(".report") as HTMLElement).dataset.id!;
  const act = btn.dataset.act;
  if (act === "delete") {
    if (!confirm("Delete this report? This cannot be undone.")) return;
    const { reports = [] } = (await chrome.storage.local.get("reports")) as { reports?: ReportIndexEntry[] };
    await chrome.storage.local.set({ reports: reports.filter((r) => r.id !== id) });
    await chrome.storage.local.remove("report:" + id);
    return renderReports();
  }
  const rec = await getRecord(id);
  if (!rec) return;
  if (act === "html") return download(`${reportFileName(rec)}.html`, "text/html", buildHtmlReport(rec));
  if (act !== "pdf" || btn.disabled) return;
  btn.disabled = true;
  btn.textContent = "Preparing PDF…";
  const r = (await chrome.runtime.sendMessage({ type: "pdf", reportId: id } satisfies PanelMessage).catch((err: unknown) => ({ ok: false, error: String(err) }))) as PdfReply | undefined;
  btn.disabled = false;
  btn.textContent = "Download PDF";
  // An older background still running after an update doesn't know this request (an unpacked extension keeps its
  // old background until it is reloaded).
  if (!r || (!r.ok && r.error === "unknown message")) {
    return alert("GQAT was updated but its background is still the old version. Reload GQAT on your browser's extensions page, then try again.");
  }
  if (!r.ok) return alert(r.error);
  // Firefox saved the PDF itself, through its own Save dialog (or the tester cancelled it).
  if ("saved" in r) return;
  download(`${reportFileName(rec)}.pdf`, "application/pdf", Uint8Array.from(atob(r.data), (c) => c.charCodeAt(0)));
});

$("delete-all-reports").addEventListener("click", async () => {
  const { reports = [] } = (await chrome.storage.local.get("reports")) as { reports?: ReportIndexEntry[] };
  if (!reports.length) return renderReports();
  if (!confirm(`Delete all ${reports.length} saved report${reports.length === 1 ? "" : "s"}, with their screenshots? This cannot be undone.`)) return;
  // Every stored report, including any the index lost track of.
  const keys = Object.keys(await chrome.storage.local.get(null)).filter((k) => k.startsWith("report:"));
  await chrome.storage.local.remove([...keys, "reports"]);
  await renderReports();
});

// ---------- the application map ----------

const STATUS_WORDS: Record<SurfaceStatus, string> = {
  live: "live",
  "needs-sign-in": "behind sign-in",
  forbidden: "forbidden",
  "not-found": "not found",
  error: "broken",
  redirect: "redirects",
  unchecked: "unchecked",
  skipped: "skipped (risky)",
};
const SOURCE_WORDS: Record<SurfaceSource, string> = { link: "linked", sitemap: "sitemap", robots: "robots.txt", script: "JavaScript", "common-path": "common path", openapi: "API description", network: "seen in use", form: "form" };
let mapShown = "";
/** "https://shop.example/a/b?x=1" → "/a/b?x=1" (the host is the scope's). */
const shortUrl = (u: string) => {
  try {
    const x = new URL(u);
    return (x.pathname + x.search || "/").slice(0, 90);
  } catch {
    return u.slice(0, 90);
  }
};

/** The application map recon built: counts, technology, notes and the full lists, folded. */
function renderMap(): void {
  const map = status.map;
  const card = $("map-card");
  card.hidden = !map && status.recon !== "mapping";
  const reviewing = status.state === "running" && status.recon === "review";
  $("map-review").hidden = !reviewing;
  $("map-state").textContent = status.recon === "mapping" ? "Mapping…" : reviewing ? "Waiting for your review" : map ? `Built in ${map.seconds} s` : "";
  if (!map) {
    if (status.recon === "mapping") setHtml($("map-counts"), '<p class="hint small">Reading links, sitemaps, robots.txt, the app\'s JavaScript and common paths…</p>');
    return;
  }
  // Rebuild the lists only when the map changes (the status arrives many times a second).
  if (mapShown === map.builtAt) return;
  mapShown = map.builtAt;
  const c = map.counts;
  const count = (n: number, label: string, cls = "") => `<div class="mc ${cls}"><b>${n}</b><span>${esc(label)}</span></div>`;
  setHtml(
    $("map-counts"),
    count(c.live, "live pages") + count(c.hidden, "hidden (not linked)", c.hidden ? "warn" : "") + count(c.needsSignIn, "behind sign-in") + count(c.forbidden, "forbidden") + count(c.broken, "broken", c.broken ? "bad" : "") + count(c.endpoints, "API endpoints") + count(c.forms, "forms"),
  );
  const tech = $("map-tech");
  tech.hidden = !map.tech.length;
  tech.textContent = map.tech.length ? `Technology: ${map.tech.join(" · ")}` : "";
  const notes = $("map-notes");
  notes.hidden = !map.notes.length;
  setHtml(notes, map.notes.map((n) => `<li>${esc(n)}</li>`).join(""));
  const pageRow = (p: SurfacePage) =>
    `<li><span class="ms ms-${p.status}">${esc(STATUS_WORDS[p.status])}</span>${!p.linked && p.status === "live" ? '<span class="ms ms-hidden">hidden</span>' : ""}${p.anonymous && p.anonymous !== p.status ? `<span class="ms">signed out: ${esc(STATUS_WORDS[p.anonymous])}</span>` : ""} <a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">${esc(shortUrl(p.url))}</a> <span class="hint">${esc(p.sources.map((x) => SOURCE_WORDS[x]).join(", "))}</span></li>`;
  const group = (title: string, items: string[]) => (items.length ? `<details class="map-list"><summary>${esc(title)} (${items.length})</summary><ul>${items.join("")}</ul></details>` : "");
  const byStatus = (st: SurfaceStatus[]) => map.pages.filter((p) => st.includes(p.status));
  setHtml(
    $("map-lists"),
    group("Hidden pages: live, but nothing links to them", map.pages.filter((p) => p.status === "live" && !p.linked).map(pageRow)) +
      group("Live pages", byStatus(["live"]).filter((p) => p.linked).map(pageRow)) +
      group("Behind sign-in or forbidden", byStatus(["needs-sign-in", "forbidden"]).map(pageRow)) +
      group("Broken, redirecting, unchecked or skipped", byStatus(["error", "redirect", "unchecked", "skipped"]).map(pageRow)) +
      group(
        "API endpoints",
        map.endpoints.map((e) => `<li><span class="ms">${esc(e.method)}</span>${e.status ? `<span class="ms ms-${e.status}">${esc(STATUS_WORDS[e.status])}</span>` : ""} ${esc(shortUrl(e.url))} <span class="hint">${esc(e.sources.map((x) => SOURCE_WORDS[x]).join(", "))}</span></li>`),
      ) +
      group("Routes with parameters (listed, not requested)", map.templates.map((t) => `<li>${esc(t)}</li>`)) +
      group("Forms", map.forms.map((f) => `<li><span class="ms">${esc(f.method)}</span> ${esc(shortUrl(f.action))} <span class="hint">on ${esc(shortUrl(f.page))} · ${esc(f.fields.join(", ") || "no named fields")}</span></li>`)),
  );
}

$("map-continue").addEventListener("click", async () => {
  ($("map-continue") as HTMLButtonElement).disabled = true;
  await chrome.runtime.sendMessage({ type: "continue", tabId } satisfies PanelMessage).catch(() => {});
  ($("map-continue") as HTMLButtonElement).disabled = false;
});

// ---------- settings ----------

async function loadSettings(): Promise<Settings> {
  const v = await chrome.storage.local.get("settings");
  const s = normalizeSettings(v.settings);
  // Settings saved by an older build (with a licence key field): store them in the current shape.
  if (v.settings && "licenceKey" in (v.settings as object)) await chrome.storage.local.set({ settings: s });
  savedServiceUrl = s.serviceUrl;
  ($("offline") as HTMLInputElement).checked = s.offline;
  ($("anthropic-key") as HTMLInputElement).value = s.anthropicKey;
  const model = $("anthropic-model") as HTMLSelectElement;
  if (!model.options.length) {
    for (const m of CLAUDE_MODELS) model.append(new Option(m.label, m.id));
  }
  // A model saved earlier that is no longer listed is kept, so the setting is not silently changed.
  if (s.anthropicModel && !CLAUDE_MODELS.some((m) => m.id === s.anthropicModel)) model.append(new Option(s.anthropicModel, s.anthropicModel));
  model.value = s.anthropicModel || DEFAULT_CLAUDE_MODEL;
  return s;
}

let savedServiceUrl = DEFAULT_SETTINGS.serviceUrl;

function readSettings(): Settings {
  return {
    serviceUrl: savedServiceUrl,
    offline: ($("offline") as HTMLInputElement).checked,
    anthropicKey: ($("anthropic-key") as HTMLInputElement).value.trim(),
    anthropicModel: ($("anthropic-model") as HTMLSelectElement).value || DEFAULT_CLAUDE_MODEL,
  };
}

/** Which brain the next scan will use, in words. */
function brainInWords(s: Settings): string {
  if (s.offline) return "the built-in rule brain (offline mode is on)";
  if (s.anthropicKey) return `Claude (${CLAUDE_MODELS.find((m) => m.id === s.anthropicModel)?.label.split(" (")[0] ?? s.anthropicModel}) with your Anthropic key`;
  return "the GQAT server's AI for your signed-in account (or the built-in rules when it cannot be reached)";
}

/** Something that is not an Anthropic key pasted into the Anthropic key box. */
function misplacedKey(s: Settings): string | null {
  if (s.anthropicKey && !s.anthropicKey.startsWith("sk-ant-")) return "That does not look like an Anthropic API key: they start with sk-ant-. Copy it again from console.anthropic.com → API Keys.";
  return null;
}

function settingsMsg(text: string, kind: "ok" | "bad" | "" = ""): void {
  const m = $("settings-msg");
  m.textContent = text;
  m.className = `msg ${kind}`;
}

$("settings-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const s = readSettings();
  const wrong = misplacedKey(s);
  if (wrong) return settingsMsg(wrong, "bad");
  await chrome.storage.local.set({ settings: s });
  settingsMsg(`Saved. Scans use ${brainInWords(s)}.`, "ok");
});

function toggleShow(inputId: string, buttonId: string): void {
  const i = $(inputId) as HTMLInputElement;
  const show = i.type === "password";
  i.type = show ? "text" : "password";
  $(buttonId).textContent = show ? "Hide" : "Show";
  $(buttonId).setAttribute("aria-pressed", String(show));
}
$("show-anthropic-key").addEventListener("click", () => toggleShow("anthropic-key", "show-anthropic-key"));

$("test-anthropic").addEventListener("click", async () => {
  const s = readSettings();
  if (!s.anthropicKey) return settingsMsg("Paste your Anthropic API key first.", "bad");
  const wrong = misplacedKey(s);
  if (wrong) return settingsMsg(wrong, "bad");
  const btn = $("test-anthropic") as HTMLButtonElement;
  btn.disabled = true;
  settingsMsg("Checking the key with Anthropic…");
  try {
    const name = await testAnthropicKey(s.anthropicKey, s.anthropicModel);
    settingsMsg(`The key works, and can use ${name}. Press Save to use it for scans.`, "ok");
  } catch (err) {
    settingsMsg(explainAnthropicError(err), "bad");
  } finally {
    btn.disabled = false;
  }
});

$("clear-anthropic").addEventListener("click", async () => {
  ($("anthropic-key") as HTMLInputElement).value = "";
  const v = await chrome.storage.local.get("settings");
  const s: Settings = { ...normalizeSettings(v.settings), anthropicKey: "" };
  await chrome.storage.local.set({ settings: s });
  settingsMsg(`Anthropic key removed from this browser. Scans use ${brainInWords(s)}.`, "ok");
});

// ---------- init ----------

async function bindTab(): Promise<void> {
  const fromQuery = Number(new URLSearchParams(location.search).get("tabId"));
  let tab: chrome.tabs.Tab | undefined;
  if (fromQuery) tab = await chrome.tabs.get(fromQuery).catch(() => undefined);
  if (!tab) [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab?.id;
  try {
    const u = new URL(tab?.url ?? "");
    tabOrigin = /^https?:$/.test(u.protocol) ? u.origin : "";
  } catch {
    tabOrigin = "";
  }
}

async function init(): Promise<void> {
  await bindTab();
  const settings = await loadSettings();
  // Signed out: only the sign-in screen shows; the rest of the panel appears once the user is signed in.
  await initAccount(settings, () => {});
  await loadLastConfig();
  await pollStatus();
  if (status.state === "running" || status.state === "stopping" || status.findings.length) showTab("live");
  // Follow the active tab when the panel is the browser's side panel (not when bound by ?tabId=).
  if (!new URLSearchParams(location.search).get("tabId")) {
    chrome.tabs.onActivated.addListener(async () => {
      await bindTab();
      await pollStatus();
      if (status.state === "idle") {
        ($("scope") as HTMLTextAreaElement).value = tabOrigin;
        refreshWarnings();
      }
    });
  }
}
void init();

