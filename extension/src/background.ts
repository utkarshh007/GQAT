// Background service worker: toolbar toggle, one run per tab, chrome.debugger (CDP) control of the tested tab,
// keeps runs alive when the panel is closed, stores finished reports.
import { LocalBrain, RemoteBrain, type Brain } from "./engine/brain.ts";
import { ClaudeBrain } from "./engine/claude.ts";
import { inScope, normalizeScope, parseScopeEntry, scopeRoot } from "./engine/scope.ts";
import { accountApi, BLOCK_REASONS, getAccount, setAccount } from "./shared/account.ts";
import { Session, type CdpTransport } from "./engine/session.ts";
import type { ActiveRun, BackgroundBroadcast, PanelMessage, PdfReply, ReportIndexEntry, RunConfig, RunRecord, RunStatus, Settings, StartReply } from "./shared/types.ts";
import { buildHtmlReport, reportFileName } from "./engine/report.ts";
import { trustedSender } from "./shared/trust.ts";
import { BridgeMissingError, bridgeTransport } from "./bridge-transport.ts";
import { ALL_MODES, normalizeSettings, SEVERITIES } from "./shared/types.ts";

const runs = new Map<number, Session>();
const finished = new Map<number, RunStatus>();
/** The GQAT server's id of the scan running in each tab. */
const scanIds = new Map<number, string>();
let keepAlive: ReturnType<typeof setInterval> | undefined;

// Chrome, Edge, Brave and Vivaldi open the panel in the browser's side panel. Chromium browsers without one (Opera,
// Arc and others) get it in a small window of its own, bound to the tab the toolbar button was clicked on.
// (The Chrome-only code below sits behind !__FIREFOX__ so the Firefox build does not contain it at all.)
let sidePanel = !__FIREFOX__ && Boolean(chrome.sidePanel?.setPanelBehavior);

function setupPanel(): void {
  if (!__FIREFOX__) {
    if (!sidePanel) return;
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {
      sidePanel = false;
    });
  }
}

// Only fires when the click doesn't open the side panel.
chrome.action.onClicked.addListener(async (tab) => {
  // Firefox: the panel is the browser's sidebar.
  if (__FIREFOX__) return void (globalThis as any).browser?.sidebarAction?.toggle();
  if (sidePanel || tab.id === undefined) return;
  const key = `panelWindow:${tab.id}`;
  const open = (await chrome.storage.session.get(key))[key] as number | undefined;
  if (open !== undefined && (await chrome.windows.get(open).catch(() => null))) {
    await chrome.windows.update(open, { focused: true });
    return;
  }
  const win = await chrome.windows.create({ url: chrome.runtime.getURL(`panel.html?tabId=${tab.id}`), type: "popup", width: 460, height: 820 });
  if (win?.id !== undefined) await chrome.storage.session.set({ [key]: win.id });
});
chrome.runtime.onInstalled.addListener(setupPanel);
chrome.runtime.onStartup.addListener(setupPanel);
setupPanel();

// A worker restart while a run was active loses the run: record that so the panel can say so.
void chrome.storage.session
  .get("activeRuns")
  .then(async (v) => {
    const active = (v.activeRuns ?? []) as number[];
    for (const tabId of active) {
      if (!runs.has(tabId)) {
        finished.set(tabId, { state: "done", actions: 0, pages: 0, findings: [], log: ["The run was interrupted because the browser restarted the extension. Start it again."] });
        if (!__FIREFOX__) chrome.debugger.detach({ tabId }).catch(() => {});
      }
    }
    await chrome.storage.session.set({ activeRuns: [] });
  })
  .catch(() => {});

// Scans reserved on the GQAT server and not yet reported finished. A fresh worker has no runs, so any scan
// still listed here was lost (the extension was reloaded, the browser closed or crashed): tell the server, or it
// counts the scan as running and refuses new ones ("Another scan is still running") until it times out.
type OpenScan = { scanId: string; serverUrl: string };
async function openScans(change?: (list: OpenScan[]) => OpenScan[]): Promise<OpenScan[]> {
  const { openScans: list = [] } = (await chrome.storage.local.get("openScans")) as { openScans?: OpenScan[] };
  if (!change) return list;
  const next = change(list);
  await chrome.storage.local.set({ openScans: next });
  return next;
}
void (async () => {
  const lost = await openScans();
  if (!lost.length) return;
  const account = await getAccount();
  for (const o of lost) {
    if (account && account.serverUrl === o.serverUrl) {
      await accountApi(o.serverUrl, `/api/v1/account/scans/${o.scanId}/finish`, { token: account.token, body: { status: "interrupted", error: "the extension restarted during the scan" } });
    }
  }
  await openScans((list) => list.filter((x) => !lost.some((l) => l.scanId === x.scanId)));
})().catch(() => {});

function persistActive(): void {
  chrome.storage.session.set({ activeRuns: [...runs.keys()] }).catch(() => {});
  if (runs.size && !keepAlive) {
    // Extension API calls reset the worker's idle timer; the debugger session also keeps it alive.
    keepAlive = setInterval(() => void chrome.runtime.getPlatformInfo(), 20_000);
  } else if (!runs.size && keepAlive) {
    clearInterval(keepAlive);
    keepAlive = undefined;
  }
}

/** chrome.debugger as a CdpTransport for one tab. */
function debuggerTransport(tabId: number): CdpTransport {
  const target = { tabId };
  const handlers = new Set<(m: string, p: any) => void>();
  const onEvent = (src: chrome.debugger.Debuggee, method: string, params?: object) => {
    if (src.tabId !== tabId) return;
    for (const h of handlers) h(method, params ?? {});
  };
  chrome.debugger.onEvent.addListener(onEvent);
  return {
    send: <T>(method: string, params?: Record<string, unknown>) => chrome.debugger.sendCommand(target, method, params) as Promise<T>,
    onEvent(h) {
      handlers.add(h);
      return () => handlers.delete(h);
    },
    async detach() {
      chrome.debugger.onEvent.removeListener(onEvent);
      await chrome.debugger.detach(target).catch(() => {});
    },
  };
}

async function getSettings(): Promise<Settings> {
  const v = await chrome.storage.local.get("settings");
  return normalizeSettings(v.settings);
}

function validConfig(c: RunConfig): string | null {
  if (!c || !Array.isArray(c.scope) || !normalizeScope(c.scope).length) return "Set at least one valid http(s) origin in the scope.";
  if (!Array.isArray(c.modes) || !c.modes.length || c.modes.some((m) => !ALL_MODES.includes(m))) return "Choose at least one test mode.";
  // The panel asks for 15 minutes to 3 hours. Shorter runs stay possible for the automated end-to-end test.
  if (!(c.minutes > 0 && c.minutes <= 180)) return "The time budget must be at most 3 hours (180 minutes).";
  if (!["safe", "standard", "full"].includes(c.safety)) return "Unknown safety level.";
  return null;
}

async function activeTabId(): Promise<number | undefined> {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tab?.id;
}

function broadcast(tabId: number, status: RunStatus): void {
  const msg: BackgroundBroadcast = { type: "update", status, tabId };
  chrome.runtime.sendMessage(msg).catch(() => {});
}

async function start(config: RunConfig, tabId: number): Promise<StartReply> {
  const bad = validConfig(config);
  if (bad) return { ok: false, error: bad };
  if (runs.get(tabId)) return { ok: false, error: "A run is already active in this tab. Stop it first." };
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab) return { ok: false, error: "The tab to test no longer exists." };
  const url = tab.url || tab.pendingUrl || "";
  if (!__FIREFOX__ && !/^https?:/.test(url) && !/^about:blank/.test(url)) {
    // The debugger cannot attach to browser pages (chrome://, the Web Store…): open the scope root first.
    const root = scopeRoot(normalizeScope(config.scope));
    if (!root) return { ok: false, error: "Set a valid scope." };
    await chrome.tabs.update(tabId, { url: root });
    await new Promise((r) => setTimeout(r, 1500));
  }
  // Firefox: the scan runs in a window the GQAT Bridge opens; check it is installed before using up a scan.
  let transport: CdpTransport | null = null;
  if (__FIREFOX__) {
    const startUrl = /^https?:/.test(url) && inScope(url, config.scope) ? url : scopeRoot(normalizeScope(config.scope));
    if (!startUrl) return { ok: false, error: "Set a valid scope." };
    try {
      transport = await bridgeTransport(startUrl);
    } catch (e) {
      return { ok: false, error: e instanceof BridgeMissingError ? "Firefox scans need the GQAT Bridge, a small companion program. Install it (run install.ps1 in the GQAT bridge folder, or install.sh on macOS and Linux), restart Firefox and try again." : `The GQAT Bridge could not open the scan window: ${(e as Error).message}` };
    }
  }
  // Every scan is reserved with the GQAT server first: it checks the account, the plan, the remaining scans and
  // the target, and counts the scan. A refusal stops here, before anything is tested.
  const account = await getAccount();
  if (!account) {
    await transport?.detach();
    return { ok: false, code: "signed_out", error: BLOCK_REASONS.signed_out! };
  }
  const origins = normalizeScope(config.scope).map((r) => {
    const e = parseScopeEntry(r)!;
    return `${e.protocol}//${e.host}${e.port ? ":" + e.port : ""}`;
  });
  const reserve = await accountApi<{ id: string }>(account.serverUrl, "/api/v1/account/scans", {
    token: account.token,
    body: { targetUrl: origins[0], scopeOrigins: origins.slice(1), modules: config.modes, safety: config.safety, startKey: crypto.randomUUID(), extensionVersion: chrome.runtime.getManifest().version, authorizationConfirmed: !!config.authorized },
  });
  if (!reserve.ok) {
    await transport?.detach();
    if (reserve.status === 401) await setAccount(null);
    return { ok: false, code: reserve.status === 401 ? "signed_out" : reserve.code, error: BLOCK_REASONS[reserve.code] ?? reserve.message };
  }
  const scanId = reserve.data.id;
  const report = (path: string, body: unknown) => accountApi<{ continue?: boolean; reason?: string }>(account.serverUrl, `/api/v1/account/scans/${scanId}/${path}`, { token: account.token, body });
  await openScans((list) => [...list, { scanId, serverUrl: account.serverUrl }]);
  const closeScan = async (body: unknown) => {
    await report("finish", body);
    await openScans((list) => list.filter((x) => x.scanId !== scanId));
  };
  if (!__FIREFOX__ && !transport) {
    try {
      await chrome.debugger.attach({ tabId }, "1.3");
    } catch (e) {
      await closeScan({ status: "failed", error: "could not attach to the tab" });
      return { ok: false, error: `Could not attach to the tab: ${(e as Error).message}` };
    }
    transport = debuggerTransport(tabId);
  }
  if (!transport) return { ok: false, error: "No page connection." };
  const settings = await getSettings();
  const local = new LocalBrain();
  let session: Session;
  const warn = (m: string) => session?.say(m);
  // The tester's own Anthropic key first (Claude, called from this browser), then the GQAT server's AI for the
  // signed-in account, else the built-in rules. Offline mode uses the built-in rules whatever is set.
  const brain: Brain = settings.offline
    ? local
    : settings.anthropicKey
      ? new ClaudeBrain(settings.anthropicKey, settings.anthropicModel, local, warn)
      : account
        ? new RemoteBrain(account.serverUrl, account.token, local, warn)
        : local;
  let lastProgress = Date.now();
  let progressN = 0;
  session = new Session(config, transport, brain, {
    onUpdate: (s) => {
      broadcast(tabId, s.status());
      // Progress to the server about every 30 s; it may tell the run to stop (scope removed, workspace suspended).
      if (Date.now() - lastProgress < 30_000) return;
      lastProgress = Date.now();
      const st = s.status();
      void report("events", { idempotencyKey: `p${++progressN}`, type: "progress", data: { pages: st.pages, actions: st.actions } }).then((r) => {
        if (r.ok && r.data.continue === false) {
          s.say(`The GQAT server asked this scan to stop (${r.data.reason ?? "not allowed"}).`);
          s.stop("error");
        }
      });
    },
    onFinish: async (record) => {
      await saveReport(record);
      const status = record.stoppedBy === "complete" || record.stoppedBy === "time" ? "completed" : record.stoppedBy === "user" ? "cancelled" : record.stats.pages > 0 ? "interrupted" : "failed";
      await closeScan({ status, pages: record.stats.pages, actions: record.stats.actions, findings: record.stats.bySeverity });
    },
  });
  runs.set(tabId, session);
  scanIds.set(tabId, scanId);
  finished.delete(tabId);
  persistActive();
  void session.run().finally(() => {
    finished.set(tabId, session.status());
    runs.delete(tabId);
    scanIds.delete(tabId);
    persistActive();
    broadcast(tabId, session.status());
  });
  return { ok: true, runId: session.runId };
}

// ---------- reports ----------

const MAX_REPORTS = 25;

async function saveReport(r: RunRecord): Promise<void> {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, r.stats.bySeverity[s] ?? 0])) as ReportIndexEntry["counts"];
  const entry: ReportIndexEntry = { id: r.id, startedAt: r.startedAt, endedAt: r.endedAt, scope: r.config.scope, modes: r.config.modes, counts, total: r.findings.length };
  const { reports = [] } = (await chrome.storage.local.get("reports")) as { reports?: ReportIndexEntry[] };
  let index = [entry, ...reports.filter((x) => x.id !== r.id)];
  for (const old of index.slice(MAX_REPORTS)) await chrome.storage.local.remove("report:" + old.id);
  index = index.slice(0, MAX_REPORTS);
  let record = r;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      await chrome.storage.local.set({ ["report:" + r.id]: record, reports: index });
      return;
    } catch {
      // Storage full: drop the oldest report, then the screenshots of this one.
      if (index.length > 1) {
        const old = index.pop()!;
        await chrome.storage.local.remove("report:" + old.id);
      } else record = { ...record, findings: record.findings.map(({ screenshot: _s, ...f }) => f) };
    }
  }
}

// ---------- messages ----------

const MESSAGE_TYPES = new Set(["start", "stop", "continue", "status", "screenshot", "pdf", "runs", "print-ready"]);

/** Every scan running in this browser, whichever tab it is in, so the panel can show and stop it from any tab. */
async function activeRuns(): Promise<ActiveRun[]> {
  const out: ActiveRun[] = [];
  for (const [tabId, s] of runs) {
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    const st = s.status();
    out.push({ tabId, title: tab?.title ?? "", url: tab?.url ?? "", state: st.state, scanId: scanIds.get(tabId) ?? "", startedAt: st.startedAt ?? "" });
  }
  return out;
}

// A1 portrait, in inches, with a page footer. The report's own print styles (@media print) lay out the pages.
const PDF_OPTIONS = {
  printBackground: true,
  paperWidth: 8.27,
  paperHeight: 11.69,
  marginTop: 0.5,
  marginBottom: 0.6,
  marginLeft: 0.4,
  marginRight: 0.4,
  displayHeaderFooter: true,
  headerTemplate: "<span></span>",
  footerTemplate: '<div style="width:100%;font-size:8px;color:#6b7280;padding:0 13mm;display:flex;justify-content:space-between"><span>GQAT by trever.si · Autonomous QA &amp; Security Report</span><span>STRICTLY CONFIDENTIAL</span><span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span></div>',
  // The report sets its own A4 margins (none on the cover page).
  preferCSSPageSize: true,
};

/** The PDF report: the HTML report printed by the browser itself in a background tab that is closed afterwards. */
async function reportPdf(reportId: string): Promise<PdfReply> {
  return __FIREFOX__ ? firefoxPdf(reportId) : chromePdf(reportId);
}

/** Firefox print pages waiting to say they are ready, by report id (see print.ts). */
const printReady = new Map<string, (ok: boolean) => void>();

/**
 * Firefox has no printToPDF for extensions, but tabs.saveAsPDF saves the active tab as a PDF through Firefox's own
 * Save dialog. The report is opened in a tab of its own (print.html), saved with the same A4 page and footer as the
 * Chrome PDF (the report's @page rules set the margins), and the tab is closed again.
 */
async function firefoxPdf(reportId: string): Promise<PdfReply> {
  const rec = (await chrome.storage.local.get("report:" + reportId))["report:" + reportId] as RunRecord | undefined;
  if (!rec) return { ok: false, error: "This report no longer exists." };
  const tabs = (globalThis as any).browser?.tabs;
  if (typeof tabs?.saveAsPDF !== "function") return { ok: false, error: "This version of Firefox cannot save a PDF from an extension. Download the HTML report, open it and use Print → Save to PDF." };
  const ready = new Promise<boolean>((resolve) => {
    printReady.set(reportId, resolve);
    setTimeout(() => resolve(false), 30_000);
  });
  // saveAsPDF saves the active tab, so the report tab is opened in front.
  const tab = await chrome.tabs.create({ url: chrome.runtime.getURL(`print.html?report=${encodeURIComponent(reportId)}`), active: true });
  try {
    if (!(await ready)) return { ok: false, error: "Could not open the report to save it as a PDF." };
    const status: string = await tabs.saveAsPDF({
      toFileName: `${reportFileName(rec)}.pdf`,
      paperSizeUnit: 0, // inches
      paperWidth: 8.27,
      paperHeight: 11.69,
      orientation: 0,
      marginTop: 0.63,
      marginBottom: 0.67,
      marginLeft: 0.51,
      marginRight: 0.51,
      shrinkToFit: false,
      scaling: 1,
      showBackgroundColors: true,
      showBackgroundImages: true,
      headerLeft: "",
      headerCenter: "",
      headerRight: "",
      footerLeft: "GQAT by trever.si · Autonomous QA & Security Report",
      footerCenter: "STRICTLY CONFIDENTIAL",
      footerRight: "Page &PT", // "Page 3 of 73"
    });
    return { ok: true, saved: status === "saved" || status === "replaced" };
  } catch (err) {
    return { ok: false, error: `Could not create the PDF: ${err instanceof Error ? err.message : String(err)}` };
  } finally {
    printReady.delete(reportId);
    if (tab.id !== undefined) await chrome.tabs.remove(tab.id).catch(() => {});
  }
}

async function chromePdf(reportId: string): Promise<PdfReply> {
  const rec = (await chrome.storage.local.get("report:" + reportId))["report:" + reportId] as RunRecord | undefined;
  if (!rec) return { ok: false, error: "This report no longer exists." };
  const tab = await chrome.tabs.create({ url: "about:blank", active: false });
  if (tab.id === undefined) return { ok: false, error: "Could not open a tab to print the report." };
  const target = { tabId: tab.id };
  const send = <T>(method: string, params?: Record<string, unknown>) => chrome.debugger.sendCommand(target, method, params) as Promise<T>;
  try {
    await chrome.debugger.attach(target, "1.3");
    const { frameTree } = await send<{ frameTree: { frame: { id: string } } }>("Page.getFrameTree");
    await send("Page.setDocumentContent", { frameId: frameTree.frame.id, html: buildHtmlReport(rec) });
    // Screenshots are data URLs: wait until every one has decoded.
    await send("Runtime.evaluate", {
      expression: "Promise.all([...document.images].map((i) => i.complete || new Promise((r) => { i.onload = i.onerror = r; })))",
      awaitPromise: true,
    });
    const { data } = await send<{ data: string }>("Page.printToPDF", PDF_OPTIONS);
    return { ok: true, data };
  } catch (err) {
    return { ok: false, error: `Could not create the PDF: ${err instanceof Error ? err.message : String(err)}` };
  } finally {
    await chrome.debugger.detach(target).catch(() => {});
    await chrome.tabs.remove(tab.id).catch(() => {});
  }
}

chrome.runtime.onMessage.addListener((msg: PanelMessage, sender, reply) => {
  if (!trustedSender(sender, chrome.runtime.id, chrome.runtime.getURL(""))) return false;
  if (!msg || typeof msg !== "object" || !MESSAGE_TYPES.has(msg.type) || (msg.tabId !== undefined && !Number.isInteger(msg.tabId))) {
    reply({ ok: false, error: "unknown message" });
    return false;
  }
  void (async () => {
    if (msg.type === "runs") return reply(await activeRuns());
    if (msg.type === "print-ready") {
      printReady.get(msg.reportId)?.(msg.ok === true);
      return reply({ ok: true });
    }
    if (msg.type === "pdf") return reply(typeof msg.reportId === "string" && /^run-[\w-]{1,60}$/.test(msg.reportId) ? await reportPdf(msg.reportId) : { ok: false, error: "Unknown report." });
    const tabId = msg.tabId ?? (await activeTabId());
    if (tabId === undefined) return reply({ ok: false, error: "No tab to test." });
    switch (msg.type) {
      case "start":
        return reply(await start(msg.config, tabId));
      case "stop": {
        const s = runs.get(tabId);
        if (s) s.stop("user");
        return reply({ ok: !!s });
      }
      case "continue": {
        const s = runs.get(tabId);
        return reply({ ok: !!s && s.continueAfterReview() });
      }
      case "status": {
        const s = runs.get(tabId);
        return reply(s ? s.status() : (finished.get(tabId) ?? { state: "idle", actions: 0, pages: 0, findings: [], log: [] }));
      }
      case "screenshot": {
        const s = runs.get(tabId);
        let shot = s?.screenshotOf(msg.findingId);
        if (!shot) {
          // A finished run: look in the stored reports.
          const { reports = [] } = (await chrome.storage.local.get("reports")) as { reports?: ReportIndexEntry[] };
          for (const e of reports.slice(0, 3)) {
            const rec = (await chrome.storage.local.get("report:" + e.id))["report:" + e.id] as RunRecord | undefined;
            shot = rec?.findings.find((f) => f.id === msg.findingId)?.screenshot;
            if (shot) break;
          }
        }
        return reply({ screenshot: shot ?? null });
      }
      default:
        return reply({ ok: false, error: "unknown message" });
    }
  })();
  return true;
});

// ---------- tab lifecycle ----------

chrome.tabs.onRemoved.addListener((tabId) => {
  runs.get(tabId)?.stop("tab-closed");
});

if (!__FIREFOX__) {
  chrome.debugger.onDetach.addListener((src, reason) => {
    if (src.tabId !== undefined) {
      const s = runs.get(src.tabId);
      if (s && !s.stoppedFlag) {
        s.say(reason === "canceled_by_user" ? "Debugging was cancelled from the browser banner." : `The debugger detached (${reason}).`);
        s.stop("detached");
      }
    }
  });
}

// New tabs opened by the tested page (target=_blank, window.open) are closed; in-scope ones are queued.
chrome.tabs.onCreated.addListener((tab) => {
  if (tab.openerTabId === undefined || tab.id === undefined) return;
  const s = runs.get(tab.openerTabId);
  if (!s || s.stoppedFlag) return;
  const url = tab.pendingUrl || tab.url || "";
  s.notePopup(url);
  chrome.tabs.remove(tab.id).catch(() => {});
  chrome.tabs.update(tab.openerTabId, { active: true }).catch(() => {});
});
