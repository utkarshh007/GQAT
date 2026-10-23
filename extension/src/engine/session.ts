// A test run against one tab: owns the CDP connection, listens to the page (exceptions, console, network), performs
// real input through CDP, keeps the steps-to-reproduce trail, records findings and coverage, and runs the modes.
import type { Action, ActionSummary, Finding, Mode, PageDigest, RunConfig, RunRecord, RunStatus, Severity } from "../shared/types.ts";
import { ALL_MODES } from "../shared/types.ts";
import { summarizeAction, type Brain } from "./brain.ts";
import { FindingStore } from "./dedupe.ts";
import { buildDigest, describeControl, PAGE_READER, sanitizeDigest, type PageInfo, type RawControl } from "./digest.ts";
import { buildStats, localSummary } from "./report.ts";
import { leaksStackTrace } from "./outcome.ts";
import { canReplay, isRisky } from "./risky.ts";
import { canonicalUrl, inScope, normalizeScope, sameOrigin, scopeRoot } from "./scope.ts";
import { endpointKey, type RecordedRequest } from "./apivariants.ts";
import { runExplore } from "./modes/explore.ts";
import { runFunctional } from "./modes/functional.ts";
import { runUi } from "./modes/ui.ts";
import { runApi } from "./modes/api.ts";
import { runMonkey } from "./modes/monkey.ts";

/** The CDP connection to the tested tab (chrome.debugger in the extension; a WebSocket/pipe client in tests). */
export interface CdpTransport {
  send<T = any>(method: string, params?: Record<string, unknown>): Promise<T>;
  onEvent(handler: (method: string, params: any) => void): () => void;
  detach(): Promise<void>;
}

export class StopError extends Error {
  constructor() {
    super("run stopped");
  }
}

export type CaptureWindow = {
  exceptions: string[];
  statuses: number[];
  requests: number;
  failures: string[];
  dialogs: string[];
  navigated: boolean;
  documentStatus?: number;
  popups: string[];
  blocked: string[];
};

type Waiter = { method: string; pred?: (p: any) => boolean; resolve: (p: any) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> };

export const VERSION = "1.0.0";
const MAX_SCREENSHOTS = 40;
const REPLAY_HEADER = "X-Netras-Replay";

const MODE_ORDER: Mode[] = ["explore", "functional", "ui", "api", "monkey"];
const MODE_WEIGHT: Record<Mode, number> = { explore: 3, functional: 3, ui: 2, api: 2, monkey: 2 };

export type SessionHooks = {
  onUpdate?: (s: Session) => void;
  /** Persist the finished record (chrome.storage.local in the extension). */
  onFinish?: (r: RunRecord) => Promise<void> | void;
};

export class Session {
  readonly runId: string;
  readonly cfg: RunConfig;
  readonly store = new FindingStore();
  readonly pages = new Set<string>();
  readonly endpoints = new Map<string, RecordedRequest & { page: string }>();
  readonly externalLinks = new Set<string>();
  readonly skippedRisky = new Set<string>();
  readonly history: ActionSummary[] = [];
  /** Steps since the last "Open": the reproduction recipe for anything that happens now. */
  trail: string[] = [];
  trailPrefix: string[] = [];
  actions = 0;
  state: RunStatus["state"] = "idle";
  currentMode?: Mode;
  startedAt = "";
  log: string[] = [];
  currentUrl = "";
  lastInScopeUrl = "";
  /** While true, the safety net lets the page's own writes through (logging in with a configured test account). */
  allowWrites = false;
  /** Discovered in-scope pages not yet visited, with how to reach them. */
  readonly queue: { url: string; from?: { page: string; text: string } }[] = [];
  readonly seenUrls = new Set<string>();

  private cdp: CdpTransport;
  private brain: Brain;
  private hooks: SessionHooks;
  private stopped = false;
  private stopReason: RunRecord["stoppedBy"] = "complete";
  private unsub: () => void = () => {};
  private waiters = new Set<Waiter>();
  private windows = new Set<CaptureWindow>();
  private inflight = new Map<string, { url: string; type: string; at: number; method: string; replay: boolean }>();
  private requestInfo = new Map<string, { url: string; method: string; type: string; replay: boolean; status?: number }>();
  private mainFrameId = "";
  private loading = false;
  private screenshots = 0;
  /** The screenshot in flight: captureScreenshot briefly overrides device metrics, so resizes wait for it. */
  private pendingShot: Promise<unknown> = Promise.resolve();
  private timedPages = new Set<string>();
  private judgedPages = new Set<string>();
  private pullingBack = false;
  private startMs = 0;
  private secrets: string[];
  private lastUpdate = 0;
  private finished?: Promise<RunRecord>;
  private stopSignal: Promise<never>;
  private rejectStop: (e: Error) => void = () => {};

  constructor(cfg: RunConfig, cdp: CdpTransport, brain: Brain, hooks: SessionHooks = {}) {
    const scope = normalizeScope(cfg.scope);
    this.cfg = { ...cfg, scope, modes: MODE_ORDER.filter((m) => cfg.modes.includes(m)), minutes: Math.max(0.5, Math.min(240, cfg.minutes || 5)) };
    this.runId = "run-" + new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14) + "-" + Math.random().toString(36).slice(2, 7);
    this.cdp = cdp;
    this.brain = brain;
    this.hooks = hooks;
    this.secrets = cfg.accounts.map((a) => a.password).filter(Boolean);
    this.stopSignal = new Promise<never>((_, reject) => {
      this.rejectStop = reject;
    });
    this.stopSignal.catch(() => {});
  }

  // ---------- lifecycle ----------

  get stoppedFlag(): boolean {
    return this.stopped;
  }

  stop(reason: RunRecord["stoppedBy"] = "user"): void {
    if (this.stopped) return;
    this.stopped = true;
    this.stopReason = reason;
    this.rejectStop(new StopError());
    if (this.state === "running") this.state = "stopping";
    this.say(`Stopping (${reason}).`);
    for (const w of this.waiters) {
      clearTimeout(w.timer);
      w.reject(new StopError());
    }
    this.waiters.clear();
    this.update(true);
  }

  check(): void {
    if (this.stopped) throw new StopError();
  }

  secondsLeft(deadline: number): number {
    return Math.max(0, (deadline - Date.now()) / 1000);
  }

  /** Runs every selected mode within the time budget, then writes the report. Resolves with the stored record. */
  run(): Promise<RunRecord> {
    if (!this.finished) this.finished = this.runInner();
    return this.finished;
  }

  private async runInner(): Promise<RunRecord> {
    this.state = "running";
    this.startedAt = new Date().toISOString();
    this.startMs = Date.now();
    const end = this.startMs + this.cfg.minutes * 60_000;
    // The time budget is a hard limit: stop wherever the engine is.
    const watchdog = setTimeout(() => this.stop("time"), end - Date.now() + 1000);
    this.say(`Run ${this.runId} started: scope ${this.cfg.scope.join(", ")}; modes ${this.cfg.modes.join(", ")}; ${this.cfg.minutes} min; safety ${this.cfg.safety}; brain ${this.brain.name === "netras" ? "Netras service" : "built-in rules"}.`);
    try {
      await this.init();
      const start = inScope(this.currentUrl, this.cfg.scope) ? this.currentUrl : scopeRoot(this.cfg.scope);
      if (!start) throw new Error("scope is empty or invalid");
      if (canonicalUrl(start) !== canonicalUrl(this.currentUrl)) await this.navigate(start);
      else await this.arrive();
      this.lastInScopeUrl = start;
      this.seenUrls.add(canonicalUrl(start));
      for (let i = 0; i < this.cfg.modes.length; i++) {
        this.check();
        const mode = this.cfg.modes[i]!;
        const rest = this.cfg.modes.slice(i);
        const weight = MODE_WEIGHT[mode] / rest.reduce((a, m) => a + MODE_WEIGHT[m], 0);
        const deadline = Date.now() + Math.max(0, end - Date.now()) * weight;
        if (deadline - Date.now() < 3000) {
          this.say(`Skipping ${mode}: no time left.`);
          continue;
        }
        this.currentMode = mode;
        this.trailPrefix = [];
        this.say(`Mode ${mode} started (${Math.round((deadline - Date.now()) / 1000)} s).`);
        this.update(true);
        try {
          if (mode === "explore") await runExplore(this, deadline);
          else if (mode === "functional") await runFunctional(this, deadline);
          else if (mode === "ui") await runUi(this, deadline);
          else if (mode === "api") await runApi(this, deadline);
          else await runMonkey(this, deadline);
        } catch (e) {
          if (e instanceof StopError || this.stopped) throw new StopError();
          this.say(`Mode ${mode} hit an internal problem and moved on: ${(e as Error).message}`);
        }
        await this.send("Emulation.clearDeviceMetricsOverride").catch(() => {});
        if (Date.now() >= end) {
          this.stopReason = "time";
          break;
        }
      }
    } catch (e) {
      if (!(e instanceof StopError) && !this.stopped) {
        this.stopReason = "error";
        this.say(`Run ended by an error: ${(e as Error).message}`);
      }
    }
    clearTimeout(watchdog);
    return this.finish();
  }

  private async finish(): Promise<RunRecord> {
    this.state = "stopping";
    this.stopped = true;
    this.unsub();
    await this.cdp.detach().catch(() => {});
    const endedAt = new Date().toISOString();
    const findings = this.store.final();
    const stats = buildStats(findings, { actions: this.actions, pages: this.pages.size, endpoints: this.endpoints.size, durationSeconds: (Date.now() - this.startMs) / 1000 });
    let summary = "";
    try {
      summary = (await withTimeout(this.brain.report(this.runId, findings, stats, this.cfg.scope), 20000)).summary;
    } catch {
      summary = localSummary(findings, stats, this.cfg.scope);
    }
    const record: RunRecord = {
      id: this.runId,
      tool: "Netras Spider",
      version: VERSION,
      startedAt: this.startedAt,
      endedAt,
      config: { ...this.cfg, accounts: this.cfg.accounts.map((a) => ({ role: a.role, loginUrl: a.loginUrl, username: a.username })) },
      brain: this.brain.name,
      summary,
      stats,
      coverage: { pages: [...this.pages], endpoints: [...this.endpoints.keys()], externalLinks: [...this.externalLinks], skippedRisky: [...this.skippedRisky] },
      findings,
      stoppedBy: this.stopReason,
    };
    this.state = "done";
    this.currentMode = undefined;
    this.say(`Run finished (${this.stopReason}): ${findings.length} findings, ${this.pages.size} pages, ${this.actions} actions.`);
    try {
      await this.hooks.onFinish?.(record);
    } catch (e) {
      this.say(`Could not save the report: ${(e as Error).message}`);
    }
    this.update(true);
    return record;
  }

  status(withScreenshots = false): RunStatus {
    const findings = this.store.final().map((f) => (withScreenshots || !f.screenshot ? f : { ...f, screenshot: "available" }));
    return { state: this.state, startedAt: this.startedAt || undefined, actions: this.actions, pages: this.pages.size, findings, currentMode: this.currentMode, log: this.log.slice(-200) };
  }

  screenshotOf(findingId: string): string | undefined {
    return this.store.list.find((f) => f.id === findingId)?.screenshot;
  }

  say(msg: string): void {
    const t = new Date().toTimeString().slice(0, 8);
    this.log.push(`${t} ${msg}`);
    if (this.log.length > 400) this.log.splice(0, this.log.length - 400);
    this.update();
  }

  update(force = false): void {
    const now = Date.now();
    if (!force && now - this.lastUpdate < 300) return;
    this.lastUpdate = now;
    try {
      this.hooks.onUpdate?.(this);
    } catch {
      /* the panel may be closed */
    }
  }

  // ---------- CDP plumbing ----------

  /** Every CDP command: fails fast once the run is stopped, and never waits more than 45 s. */
  async send<T = any>(method: string, params?: Record<string, unknown>): Promise<T> {
    this.check();
    return Promise.race([withTimeout(this.cdp.send<T>(method, params), 45000, method), this.stopSignal]);
  }

  waitFor(method: string, timeoutMs: number, pred?: (p: any) => boolean): Promise<any> {
    this.check();
    return new Promise((resolve, reject) => {
      const w: Waiter = {
        method,
        pred,
        resolve: (p) => {
          clearTimeout(w.timer);
          this.waiters.delete(w);
          resolve(p);
        },
        reject,
        timer: setTimeout(() => {
          this.waiters.delete(w);
          reject(new Error(`timeout waiting for ${method}`));
        }, timeoutMs),
      };
      this.waiters.add(w);
    });
  }

  async sleep(ms: number): Promise<void> {
    this.check();
    await new Promise((r) => setTimeout(r, ms));
    this.check();
  }

  private async init(): Promise<void> {
    this.unsub = this.cdp.onEvent((m, p) => {
      try {
        this.onEvent(m, p);
      } catch (e) {
        this.say(`event handler error: ${(e as Error).message}`);
      }
    });
    await this.send("Page.enable");
    await this.send("Runtime.enable");
    await this.send("Network.enable", { maxPostDataSize: 65536 });
    await this.send("Log.enable");
    await this.send("Page.setInterceptFileChooserDialog", { enabled: true }).catch(() => {});
    await this.send("Page.addScriptToEvaluateOnNewDocument", {
      source: "try{window.__netrasCls=0;new PerformanceObserver(function(l){for(const e of l.getEntries()){if(!e.hadRecentInput)window.__netrasCls+=e.value}}).observe({type:'layout-shift',buffered:true})}catch(e){}",
    });
    const patterns: Record<string, unknown>[] = [{ urlPattern: "*", resourceType: "Document", requestStage: "Request" }];
    if (this.cfg.safety !== "full") {
      patterns.push({ urlPattern: "*", resourceType: "XHR", requestStage: "Request" }, { urlPattern: "*", resourceType: "Fetch", requestStage: "Request" }, { urlPattern: "*", resourceType: "Other", requestStage: "Request" });
    }
    await this.send("Fetch.enable", { patterns });
    const tree = await this.send<{ frameTree: { frame: { id: string; url: string } } }>("Page.getFrameTree");
    this.mainFrameId = tree.frameTree.frame.id;
    this.currentUrl = tree.frameTree.frame.url;
  }

  private onEvent(method: string, p: any): void {
    for (const w of [...this.waiters]) if (w.method === method && (!w.pred || w.pred(p))) w.resolve(p);
    switch (method) {
      case "Fetch.requestPaused":
        void this.onRequestPaused(p);
        break;
      case "Runtime.exceptionThrown":
        this.onException(p);
        break;
      case "Runtime.consoleAPICalled":
        if (p.type === "error" || p.type === "assert") {
          const text = (p.args || []).map((a: any) => a.value ?? a.description ?? "").join(" ").slice(0, 300);
          if (text && !/netras/i.test(text)) this.addFinding({ mode: this.currentMode, severity: "minor", kind: "console-error", title: `Console error: ${firstLine(text)}`, detail: `The page logged an error to the console: ${text}`, screenshot: false });
        }
        break;
      case "Log.entryAdded": {
        const e = p.entry;
        if (e.level === "error" && e.source !== "network" && e.source !== "violation" && e.source !== "intervention") {
          this.addFinding({ mode: this.currentMode, severity: "minor", kind: "console-error", title: `Console error: ${firstLine(e.text)}`, detail: `The browser reported: ${e.text}${e.url ? ` (${e.url})` : ""}`, screenshot: false });
        }
        break;
      }
      case "Network.requestWillBeSent": {
        const r = p.request;
        const replay = !!(r.headers && (r.headers[REPLAY_HEADER] || r.headers[REPLAY_HEADER.toLowerCase()]));
        this.inflight.set(p.requestId, { url: r.url, type: p.type, at: Date.now(), method: r.method, replay });
        this.requestInfo.set(p.requestId, { url: r.url, method: r.method, type: p.type, replay });
        if (this.requestInfo.size > 3000) this.requestInfo.delete(this.requestInfo.keys().next().value!);
        for (const w of this.windows) w.requests++;
        if ((p.type === "XHR" || p.type === "Fetch") && !replay && inScope(r.url, this.cfg.scope) && sameOrigin(r.url, this.currentUrl || r.url)) {
          const ct = r.headers?.["Content-Type"] ?? r.headers?.["content-type"];
          const rec = { method: r.method, url: r.url, body: r.postData, contentType: ct, page: this.currentUrl };
          const key = endpointKey(rec);
          if (!this.endpoints.has(key)) {
            this.endpoints.set(key, rec);
            this.say(`Recorded endpoint ${key.replace(/^(\w+) https?:\/\/[^/]+/, "$1 ")}`);
          }
        }
        break;
      }
      case "Network.responseReceived":
        this.onResponse(p);
        break;
      case "Network.loadingFinished":
      case "Network.loadingFailed": {
        this.inflight.delete(p.requestId);
        if (method === "Network.loadingFailed") this.onLoadingFailed(p);
        else {
          const info = this.requestInfo.get(p.requestId);
          if (info && info.status && info.status >= 500 && !info.replay && (info.type === "XHR" || info.type === "Fetch" || info.type === "Document")) void this.checkLeak(p.requestId, info);
        }
        break;
      }
      case "Page.javascriptDialogOpening": {
        for (const w of this.windows) w.dialogs.push(`${p.type}: ${p.message}`);
        this.say(`Dialog (${p.type}) "${String(p.message).slice(0, 80)}" ${p.type === "confirm" ? "dismissed for safety" : "accepted"}.`);
        void this.send("Page.handleJavaScriptDialog", { accept: p.type !== "confirm" || this.cfg.safety === "full", promptText: "" }).catch(() => {});
        break;
      }
      case "Page.fileChooserOpened":
        for (const w of this.windows) w.dialogs.push("file chooser");
        break;
      case "Page.frameStartedLoading":
        if (p.frameId === this.mainFrameId) this.loading = true;
        break;
      case "Page.frameStoppedLoading":
        if (p.frameId === this.mainFrameId) this.loading = false;
        break;
      case "Page.frameNavigated":
        if (!p.frame.parentId) {
          this.mainFrameId = p.frame.id;
          const url = p.frame.url + (p.frame.urlFragment ?? "");
          if (canonicalUrl(url) !== canonicalUrl(this.currentUrl)) for (const w of this.windows) w.navigated = true;
          this.currentUrl = url;
          if (inScope(url, this.cfg.scope)) this.lastInScopeUrl = url;
          else if (!this.stopped && !/^(about:blank|chrome-error:)/.test(url)) void this.pullBack(url);
        }
        break;
      case "Page.navigatedWithinDocument":
        if (p.frameId === this.mainFrameId) {
          if (canonicalUrl(p.url) !== canonicalUrl(this.currentUrl)) for (const w of this.windows) w.navigated = true;
          this.currentUrl = p.url;
        }
        break;
      case "Inspector.detached":
        this.stop("detached");
        break;
      default:
        break;
    }
  }

  private async onRequestPaused(p: any): Promise<void> {
    const url: string = p.request.url;
    const method: string = p.request.method;
    try {
      if (p.resourceType === "Document") {
        if (p.frameId === this.mainFrameId && !inScope(url, this.cfg.scope) && /^https?:/.test(url)) {
          this.externalLinks.add(url);
          this.say(`Blocked navigation outside the scope: ${url}`);
          for (const w of this.windows) w.blocked.push(url);
          await this.send("Fetch.failRequest", { requestId: p.requestId, errorReason: "BlockedByClient" });
          return;
        }
      } else if (!this.allowWrites && /^https?:/.test(url) && !canReplay(method, url, this.cfg.safety)) {
        this.say(`Safety net blocked the page's ${method} ${shortUrl(url)} (${this.cfg.safety} level).`);
        for (const w of this.windows) w.blocked.push(`${method} ${url}`);
        await this.send("Fetch.failRequest", { requestId: p.requestId, errorReason: "BlockedByClient" });
        return;
      }
      await this.send("Fetch.continueRequest", { requestId: p.requestId });
    } catch {
      /* the request may be gone */
    }
  }

  private onException(p: any): void {
    const d = p.exceptionDetails;
    const desc: string = d.exception?.description || d.exception?.value || d.text || "Uncaught exception";
    const head = firstLine(desc.startsWith("Uncaught") ? desc : desc);
    for (const w of this.windows) w.exceptions.push(head);
    // Rejections caused by the safety net blocking a write are expected, not defects.
    if (/Failed to fetch|NetworkError|ERR_BLOCKED_BY_CLIENT/i.test(desc) && [...this.windows].some((w) => w.blocked.length)) return;
    const where = d.url ? ` at ${shortUrl(d.url)}:${(d.lineNumber ?? 0) + 1}:${(d.columnNumber ?? 0) + 1}` : "";
    const stack = desc.split("\n").slice(1, 4).join(" ").trim();
    this.addFinding({
      mode: this.currentMode,
      severity: "major",
      kind: "js-exception",
      title: `Uncaught exception: ${head}`,
      detail: `The page threw an uncaught JavaScript exception${where}: ${head}.${stack ? " Stack: " + stack.slice(0, 300) : ""}`,
      expectation: `Observe the uncaught ${head.split(":")[0]} in the browser console (DevTools > Console).`,
    });
  }

  private onResponse(p: any): void {
    const r = p.response;
    const status: number = r.status;
    const info = this.requestInfo.get(p.requestId);
    if (info) info.status = status;
    if (info?.replay) return;
    for (const w of this.windows) {
      w.statuses.push(status);
      if (p.type === "Document" && p.frameId === this.mainFrameId) w.documentStatus = status;
    }
    if (status < 400) return;
    const url: string = r.url;
    if (/\/favicon\.ico($|\?)/.test(url)) return;
    const method = info?.method ?? "GET";
    if (p.type === "Document" && p.frameId === this.mainFrameId) {
      const path = shortUrl(url);
      if (status >= 500) this.addFinding({ mode: this.currentMode, severity: "critical", kind: "server-error-page", title: `Page ${path} fails with HTTP ${status}`, detail: `Opening ${url} returns HTTP ${status} (${r.statusText || "server error"}).`, url, expectation: `Observe the server error page (HTTP ${status}).` });
      else this.addFinding({ mode: this.currentMode, severity: status === 404 || status === 410 ? "major" : "minor", kind: "dead-link", title: `Broken link: ${path} returns ${status}`, detail: `Navigating to ${url} returns HTTP ${status}${status === 404 ? " (Not Found)" : ""}. Users following this link reach an error page.`, url, expectation: `Observe the HTTP ${status} page.` });
      return;
    }
    if (p.type === "XHR" || p.type === "Fetch") {
      if (status >= 500) this.addFinding({ mode: this.currentMode, severity: "critical", kind: "server-error", title: `API ${method} ${endpointPath(url)} returned ${status}`, detail: `A request the page made, ${method} ${url}, failed with HTTP ${status}.`, expectation: `Observe the failed ${method} request (HTTP ${status}) in DevTools > Network.` });
      else if (status === 404 || status === 405) this.addFinding({ mode: this.currentMode, severity: "minor", kind: "api-missing", title: `API ${method} ${endpointPath(url)} returned ${status}`, detail: `The page called ${method} ${url} and got HTTP ${status}.`, screenshot: false, expectation: `Observe the ${status} response in DevTools > Network.` });
      return;
    }
    if (inScope(url, this.cfg.scope) && ["Script", "Stylesheet", "Image", "Font", "Media"].includes(p.type)) {
      this.addFinding({ mode: this.currentMode, severity: p.type === "Script" || p.type === "Stylesheet" ? "major" : "minor", kind: "broken-resource", title: `Broken ${p.type.toLowerCase()}: ${shortUrl(url)} returns ${status}`, detail: `The page loads ${url}, which returns HTTP ${status}.`, screenshot: false, expectation: `Observe the failed ${p.type.toLowerCase()} request in DevTools > Network.` });
    }
  }

  private onLoadingFailed(p: any): void {
    const info = this.requestInfo.get(p.requestId);
    if (!info || info.replay || p.canceled || p.blockedReason) return;
    if (/ERR_BLOCKED_BY_CLIENT|ERR_ABORTED|ERR_CACHE_MISS/.test(p.errorText)) return;
    for (const w of this.windows) w.failures.push(`${info.method} ${info.url}: ${p.errorText}`);
    if (!inScope(info.url, this.cfg.scope)) return;
    this.addFinding({ mode: this.currentMode, severity: "major", kind: "request-failed", title: `Request failed: ${info.method} ${shortUrl(info.url)} (${p.errorText})`, detail: `The ${info.type} request ${info.method} ${info.url} failed at the network level: ${p.errorText}.`, screenshot: false, expectation: "Observe the failed request in DevTools > Network." });
  }

  private async checkLeak(requestId: string, info: { url: string; method: string }): Promise<void> {
    try {
      const b = await this.send<{ body: string; base64Encoded: boolean }>("Network.getResponseBody", { requestId });
      const body = b.base64Encoded ? atob(b.body) : b.body;
      const leak = leaksStackTrace(body);
      if (leak) this.addFinding({ mode: this.currentMode, severity: "major", kind: "stack-trace", title: `Server error response leaks internals: ${info.method} ${shortUrl(info.url)}`, detail: `The error response exposes implementation details ("${leak}"). Stack traces and file paths help attackers.`, screenshot: false, expectation: "Observe the response body in DevTools > Network > Response." });
    } catch {
      /* body not available */
    }
  }

  private async pullBack(url: string): Promise<void> {
    if (this.pullingBack) return;
    this.pullingBack = true;
    try {
      this.externalLinks.add(url);
      const back = this.lastInScopeUrl || scopeRoot(this.cfg.scope);
      this.say(`The tab left the scope (${url}); pulling it back to ${back}.`);
      if (back) await this.send("Page.navigate", { url: back });
    } catch {
      /* ignore */
    } finally {
      this.pullingBack = false;
    }
  }

  // ---------- capture, settle, findings ----------

  async capture<T>(fn: () => Promise<T>): Promise<{ result: T; w: CaptureWindow }> {
    const w: CaptureWindow = { exceptions: [], statuses: [], requests: 0, failures: [], dialogs: [], navigated: false, popups: [], blocked: [] };
    this.windows.add(w);
    try {
      const result = await fn();
      return { result, w };
    } finally {
      this.windows.delete(w);
    }
  }

  /** Called by the background when the tested tab opens another tab (target=_blank, window.open). */
  notePopup(url: string): void {
    for (const w of this.windows) w.popups.push(url);
    if (url && !inScope(url, this.cfg.scope)) this.externalLinks.add(url);
    else if (url) this.enqueue(url);
    this.say(`Closed a new tab the page opened: ${url || "(blank)"}`);
  }

  /** Waits until the page is quiet: no main-frame load in progress and no requests in flight for 250 ms. */
  async settle(maxMs = 2500): Promise<void> {
    const start = Date.now();
    let quietSince = 0;
    await this.sleep(120);
    while (Date.now() - start < maxMs) {
      const now = Date.now();
      let busy = this.loading;
      for (const [, r] of this.inflight) if (now - r.at < 6000 && r.type !== "EventSource" && r.type !== "WebSocket" && r.type !== "Ping") busy = true;
      if (!busy) {
        if (!quietSince) quietSince = now;
        if (now - quietSince >= 250) return;
      } else quietSince = 0;
      await this.sleep(80);
    }
  }

  addFinding(f: { mode?: Mode; severity: Severity; kind: string; title: string; detail: string; url?: string; steps?: string[]; expectation?: string; screenshot?: boolean }): void {
    if (this.state === "done") return;
    const steps = f.steps ?? [...this.trailPrefix, ...this.trail, ...(f.expectation ? [f.expectation] : [])];
    const finding: Finding = {
      id: "f" + (this.store.list.length + 1) + "-" + Math.random().toString(36).slice(2, 6),
      mode: f.mode ?? this.currentMode ?? "explore",
      severity: f.severity,
      kind: f.kind,
      title: f.title.slice(0, 200),
      detail: f.detail.slice(0, 1500),
      url: f.url ?? this.currentUrl,
      at: new Date().toISOString(),
      steps: steps.length ? steps : [`Open ${f.url ?? this.currentUrl}`],
    };
    const res = this.store.add(finding);
    if (!res.added) return;
    this.say(`[${finding.severity}] ${finding.title}`);
    this.update(true);
    if (f.screenshot !== false && finding.severity !== "info" && this.screenshots < MAX_SCREENSHOTS && !this.stopped) {
      this.screenshots++;
      this.pendingShot = withTimeout(this.screenshot(), 8000, "screenshot")
        .then((s) => {
          if (s) finding.screenshot = s;
          this.update();
        })
        .catch((e) => {
          if (!this.stopped) this.say(`Screenshot for "${finding.title.slice(0, 60)}" skipped: ${(e as Error).message}`);
        });
    }
  }

  async screenshot(maxWidth = 800): Promise<string | undefined> {
    const m = await this.send<any>("Page.getLayoutMetrics");
    const vv = m.cssVisualViewport ?? m.visualViewport;
    const width = Math.max(1, Math.round(vv.clientWidth));
    const height = Math.max(1, Math.round(Math.min(vv.clientHeight, 1400)));
    const scale = Math.min(1, maxWidth / width);
    const r = await this.send<{ data: string }>("Page.captureScreenshot", { format: "jpeg", quality: 55, clip: { x: vv.pageX, y: vv.pageY, width, height, scale } });
    return r?.data ? "data:image/jpeg;base64," + r.data : undefined;
  }

  // ---------- reading ----------

  async evaluate<T>(expression: string, timeoutMs = 8000): Promise<T> {
    this.check();
    const r = await withTimeout(this.send<any>("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true, userGesture: true }), timeoutMs);
    if (r.exceptionDetails) throw new Error("evaluate failed: " + (r.exceptionDetails.exception?.description ?? r.exceptionDetails.text));
    return r.result?.value as T;
  }

  call<T>(fn: (...args: any[]) => T, ...args: unknown[]): Promise<Awaited<T>> {
    return this.evaluate<Awaited<T>>(`(${fn.toString()})(...${JSON.stringify(args)})`);
  }

  async read(): Promise<PageInfo> {
    const raw = await this.call(PAGE_READER);
    return buildDigest(raw, this.cfg.safety);
  }

  mutations(): Promise<number> {
    return this.evaluate<number>("(window.__netras && window.__netras.mut) || 0");
  }

  /** The digest as it may leave the browser: secrets and card numbers removed. */
  safeDigest(d: PageDigest): PageDigest {
    return sanitizeDigest(d, this.secrets);
  }

  // ---------- coverage ----------

  enqueue(url: string, from?: { page: string; text: string }): void {
    if (!/^https?:/.test(url)) return;
    if (!inScope(url, this.cfg.scope)) {
      this.externalLinks.add(url);
      return;
    }
    if (/\.(pdf|zip|png|jpe?g|gif|svg|webp|mp4|mp3|csv|xlsx?|docx?|exe|dmg)(\?|$)/i.test(url)) return;
    const c = canonicalUrl(url);
    if (this.seenUrls.has(c)) return;
    this.seenUrls.add(c);
    // Links are controls too: never follow one that signs out, deletes, pays… at this safety level.
    if (this.riskyUrl(url, from?.text ?? "")) return;
    this.queue.push({ url: c, from });
  }

  /** True (and recorded as skipped) when a link's text or URL is risky at this safety level. */
  riskyUrl(url: string, text = ""): boolean {
    const risk = isRisky({ tag: "a", text, href: url }, this.cfg.safety);
    if (risk.risky) this.skippedRisky.add(`link "${text || shortUrl(url)}" to ${shortUrl(url)} (${risk.reasons.join(", ")})`);
    return risk.risky;
  }

  /** Called whenever a new document is shown: coverage, load time, judging. */
  async arrive(): Promise<void> {
    const url = canonicalUrl(this.currentUrl);
    if (!inScope(url, this.cfg.scope)) return;
    const isNew = !this.pages.has(url);
    this.pages.add(url);
    this.seenUrls.add(url);
    if (!this.timedPages.has(url)) {
      this.timedPages.add(url);
      try {
        const t = await this.evaluate<{ load: number; ttfb: number } | null>(
          "(() => { const n = performance.getEntriesByType('navigation')[0]; if (!n) return null; const end = n.loadEventEnd || n.domContentLoadedEventEnd || performance.now(); return { load: Math.round(end - n.startTime), ttfb: Math.round(n.responseStart - n.requestStart) }; })()",
        );
        if (t && t.load > 3000) {
          this.addFinding({
            mode: this.currentMode,
            severity: t.load > 8000 ? "major" : "minor",
            kind: "slow-page",
            title: `Slow page: ${shortUrl(url)} took ${(t.load / 1000).toFixed(1)} s to load`,
            detail: `The page took ${(t.load / 1000).toFixed(1)} s to finish loading (the server took ${(t.ttfb / 1000).toFixed(1)} s to start answering). Pages should load in under 3 s.`,
            url,
            steps: [`Open ${url}`, `Observe that loading takes about ${(t.load / 1000).toFixed(1)} s (DevTools > Network shows the timing).`],
            screenshot: false,
          });
        }
      } catch {
        /* not ready */
      }
    }
    if (isNew) {
      this.say(`Page ${shortUrl(url)}`);
      this.update();
    }
  }

  async judge(info: PageInfo): Promise<void> {
    const url = canonicalUrl(info.digest.url);
    if (this.judgedPages.has(url)) return;
    this.judgedPages.add(url);
    let shot: string | undefined;
    if (this.brain.name === "netras") shot = (await this.screenshot(1280).catch(() => undefined))?.replace(/^data:image\/jpeg;base64,/, "");
    const r = await this.brain.judge({ runId: this.runId, page: this.safeDigest(info.digest), screenshot: shot });
    for (const i of r.issues.slice(0, 5)) {
      this.addFinding({ mode: this.currentMode, severity: i.severity, kind: "judge", title: `${i.title} (${shortUrl(url)})`, detail: i.detail, url, expectation: `Observe: ${i.detail}` });
    }
  }

  async decide(info: PageInfo, goal: string, deadline: number): Promise<{ action: Action; reason: string }> {
    const r = await this.brain.decide({ runId: this.runId, mode: this.currentMode ?? "explore", goal, page: this.safeDigest(info.digest), history: this.history.slice(-20), budget: { secondsLeft: Math.round(this.secondsLeft(deadline)) }, safety: this.cfg.safety, scope: this.cfg.scope });
    return r;
  }

  noteAction(action: Action, outcome: string, label?: string): void {
    this.actions++;
    this.history.push({ action: summarizeAction(action, label), url: this.currentUrl, outcome: outcome.slice(0, 200), at: new Date().toISOString() });
    if (this.history.length > 200) this.history.splice(0, this.history.length - 200);
    this.update();
  }

  step(text: string): void {
    this.trail.push(text);
    if (this.trail.length > 16) this.trail.splice(1, this.trail.length - 15, "(earlier steps omitted)");
  }

  // ---------- actions (real CDP input) ----------

  /** Opens an in-scope URL and waits for it to load. Steps restart from "Open". */
  async navigate(url: string, steps?: string[]): Promise<boolean> {
    this.check();
    if (!inScope(url, this.cfg.scope)) {
      this.externalLinks.add(url);
      return false;
    }
    if (this.riskyUrl(url)) return false;
    this.trail = steps ? [...steps] : [`Open ${url}`];
    const loaded = this.waitFor("Page.loadEventFired", 20000).catch((e) => e as Error);
    const r = await this.send<{ errorText?: string; loaderId?: string }>("Page.navigate", { url });
    this.noteAction({ kind: "navigate", url }, r.errorText ?? "ok");
    if (r.errorText) {
      if (!/ERR_BLOCKED_BY_CLIENT|ERR_ABORTED/.test(r.errorText) && inScope(url, this.cfg.scope)) {
        this.addFinding({ severity: "major", kind: "navigation-failed", title: `Page ${shortUrl(url)} could not be loaded (${r.errorText})`, detail: `Navigating to ${url} failed: ${r.errorText}.`, url, expectation: `Observe the browser error ${r.errorText}.` });
      }
      return false;
    }
    if (r.loaderId) {
      const res = await loaded;
      if (res instanceof StopError) throw res;
      if (res instanceof Error) {
        this.addFinding({ severity: "major", kind: "slow-page", title: `Page ${shortUrl(url)} did not finish loading in 20 s`, detail: `The load event never fired within 20 s of opening ${url}.`, url, steps: [`Open ${url}`, "Observe that the page keeps loading for more than 20 s."], screenshot: true });
      }
    }
    this.currentUrl = url;
    await this.settle(2500);
    await this.arrive();
    return true;
  }

  async reload(): Promise<void> {
    const loaded = this.waitFor("Page.loadEventFired", 20000).catch(() => null);
    this.step("Reload the page");
    await this.send("Page.reload", {});
    this.noteAction({ kind: "reload" }, "ok");
    await loaded;
    this.check();
    await this.settle();
  }

  async back(): Promise<boolean> {
    const h = await this.send<{ currentIndex: number; entries: { id: number; url: string }[] }>("Page.getNavigationHistory");
    const prev = h.entries[h.currentIndex - 1];
    if (!prev || !inScope(prev.url, this.cfg.scope)) return false;
    this.step("Press the browser Back button");
    const loaded = this.waitFor("Page.frameStoppedLoading", 8000).catch(() => null);
    await this.send("Page.navigateToHistoryEntry", { entryId: prev.id });
    this.noteAction({ kind: "back" }, "ok");
    await loaded;
    this.check();
    await this.settle();
    await this.arrive();
    return true;
  }

  async forward(): Promise<boolean> {
    const h = await this.send<{ currentIndex: number; entries: { id: number; url: string }[] }>("Page.getNavigationHistory");
    const next = h.entries[h.currentIndex + 1];
    if (!next || !inScope(next.url, this.cfg.scope)) return false;
    this.step("Press the browser Forward button");
    await this.send("Page.navigateToHistoryEntry", { entryId: next.id });
    this.actions++;
    await this.settle();
    await this.arrive();
    return true;
  }

  /** Scrolls a control into view and returns its centre, or why it cannot be clicked. */
  private async locate(id: string): Promise<{ x: number; y: number } | { error: string }> {
    const r = await this.evaluate<{ x: number; y: number; covered: string } | null>(`(() => {
      const el = document.querySelector('[data-netras-id="${id}"]');
      if (!el) return null;
      el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
      const r = el.getBoundingClientRect();
      if (r.width < 1 || r.height < 1) return null;
      const x = Math.min(Math.max(r.left + r.width / 2, 1), innerWidth - 1), y = Math.min(Math.max(r.top + r.height / 2, 1), innerHeight - 1);
      const top = document.elementFromPoint(x, y);
      const ok = !top || top === el || el.contains(top) || top.contains(el) || (el.labels && Array.from(el.labels).some(l => l.contains(top)));
      return { x, y, covered: ok ? '' : (top.tagName.toLowerCase() + (top.id ? '#' + top.id : '') + ' "' + (top.textContent || '').trim().slice(0, 40) + '"') };
    })()`);
    if (!r) return { error: "not found or not visible" };
    if (r.covered) return { error: `covered by ${r.covered}` };
    return { x: r.x, y: r.y };
  }

  async mouseClick(x: number, y: number, clickCount = 1): Promise<void> {
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
    for (let i = 1; i <= clickCount; i++) {
      await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: i });
      await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", buttons: 0, clickCount: i });
    }
  }

  /** Clicks a control with real mouse events. Refuses risky controls. Returns false if it could not be clicked. */
  async click(c: RawControl, risky: boolean, opts: { double?: boolean } = {}): Promise<boolean> {
    this.check();
    if (risky) {
      this.skippedRisky.add(`${describeControl(c)} on ${shortUrl(this.currentUrl)}`);
      return false;
    }
    const pos = await this.locate(c.id);
    if ("error" in pos) return false;
    this.step(`${opts.double ? "Double-click" : "Click"} the ${describeControl(c)}`);
    await this.mouseClick(pos.x, pos.y, opts.double ? 2 : 1);
    this.noteAction({ kind: "click", target: c.id }, "ok", c.text || c.ariaLabel);
    return true;
  }

  /** Clears a field and types text into it with Input.insertText (date-like inputs get their value set directly). */
  async type(c: { id: string; type: string; label: string; tag?: string }, text: string, stepText?: string): Promise<boolean> {
    this.check();
    if (c.type === "password" && !this.allowWrites) return false;
    const mode = await this.evaluate<string | null>(`(() => {
      const el = document.querySelector('[data-netras-id="${c.id}"]');
      if (!el) return null;
      el.scrollIntoView({ block: 'center', behavior: 'instant' });
      el.focus();
      const direct = /^(date|datetime-local|month|week|time|color|range|select-one|select-multiple)$/.test(el.type || '');
      if ('value' in el) {
        const proto = Object.getPrototypeOf(el);
        const set = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
        if (set) set.call(el, ''); else el.value = '';
        el.dispatchEvent(new Event('input', { bubbles: true }));
      } else if (el.isContentEditable) el.textContent = '';
      return direct ? 'direct' : 'type';
    })()`);
    if (!mode) return false;
    const shown = text.length > 60 ? `a ${text.length}-character text ("${text.slice(0, 30)}…")` : `"${text}"`;
    this.step(stepText ?? `Type ${shown} into the ${fieldName(c)}`);
    if (mode === "direct") {
      await this.evaluate(`(() => { const el = document.querySelector('[data-netras-id="${c.id}"]'); const set = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value')?.set; set ? set.call(el, ${JSON.stringify(text)}) : (el.value = ${JSON.stringify(text)}); el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); })()`);
    } else if (text) {
      await this.send("Input.insertText", { text });
    }
    // Leave the field the way a user would, so change/blur validation runs.
    await this.evaluate(`(() => { const el = document.querySelector('[data-netras-id="${c.id}"]'); if (el) { el.dispatchEvent(new Event('change', { bubbles: true })); } })()`);
    this.noteAction({ kind: "type", target: c.id, text: "" }, "ok", c.label);
    return true;
  }

  async selectOption(c: { id: string; label: string; type: string }, value: string): Promise<boolean> {
    const ok = await this.evaluate<boolean>(`(() => { const el = document.querySelector('[data-netras-id="${c.id}"]'); if (!el) return false; el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
    if (ok) {
      this.step(`Choose "${value}" in the ${fieldName(c)}`);
      this.noteAction({ kind: "select", target: c.id, value }, "selected");
    }
    return ok;
  }

  async setChecked(c: { id: string; label: string; type: string }, checked: boolean): Promise<void> {
    const changed = await this.evaluate<boolean>(`(() => { const el = document.querySelector('[data-netras-id="${c.id}"]'); if (!el || el.checked === ${checked}) return false; el.click(); return true; })()`);
    if (changed) {
      this.step(`${checked ? "Tick" : "Untick"} the ${fieldName(c)}`);
      this.actions++;
    }
  }

  async key(key: string): Promise<void> {
    const k = KEYS[key] ?? { code: key, keyCode: key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0, text: key.length === 1 ? key : undefined };
    const base = { key: key === "Space" ? " " : key, code: k.code, windowsVirtualKeyCode: k.keyCode, nativeVirtualKeyCode: k.keyCode };
    await this.send("Input.dispatchKeyEvent", { type: k.text ? "keyDown" : "rawKeyDown", ...base, ...(k.text ? { text: k.text, unmodifiedText: k.text } : {}) });
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
    this.step(`Press ${key === " " ? "Space" : key}`);
    this.noteAction({ kind: "key", key }, "pressed");
  }

  async resize(width: number, height: number, label?: string): Promise<void> {
    await withTimeout(this.pendingShot, 5000, "screenshot").catch(() => {});
    await this.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
    this.step(`Resize the browser window to ${width}×${height}${label ? ` (${label})` : ""}`);
    this.noteAction({ kind: "resize", width, height }, "resized");
    // Wait until the page has really re-laid out at the new width.
    for (let i = 0; i < 20; i++) {
      await this.sleep(100);
      const w = await this.evaluate<number>("innerWidth").catch(() => width);
      if (w === width) break;
      if (i === 9) await this.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
    }
  }

  /** Brain-proposed actions, validated against the page, scope and safety before running. */
  async perform(a: Action, info: PageInfo): Promise<string> {
    const byId = new Map(info.raw.controls.map((c) => [c.id, c]));
    switch (a.kind) {
      case "click": {
        const c = byId.get(a.target);
        if (!c) return "no such control";
        return (await this.click(c, info.riskyReasons.has(c.id))) ? "clicked" : "could not click";
      }
      case "type": {
        const c = byId.get(a.target);
        if (!c || info.riskyReasons.has(c.id)) return "no such field";
        return (await this.type({ id: c.id, type: c.inputType, label: c.text, tag: c.tag }, a.text)) ? "typed" : "could not type";
      }
      case "select": {
        const c = byId.get(a.target);
        if (!c) return "no such field";
        return (await this.selectOption({ id: c.id, label: c.text, type: "select" }, a.value)) ? "selected" : "could not select";
      }
      case "navigate":
        return (await this.navigate(a.url)) ? "navigated" : "refused (out of scope)";
      case "key":
        await this.key(a.key);
        return "pressed";
      case "back":
        return (await this.back()) ? "went back" : "no in-scope page to go back to";
      case "reload":
        await this.reload();
        return "reloaded";
      case "resize":
        await this.resize(a.width, a.height);
        return "resized";
      case "submit": {
        const f = info.raw.forms.find((x) => x.id === a.formId);
        const sub = f && byId.get(f.submitId);
        if (!sub) return "no submit control";
        return (await this.click(sub, info.riskyReasons.has(sub.id))) ? "submitted" : "refused (risky)";
      }
      default:
        return "done";
    }
  }

  /** Returns to an in-scope page if the tab wandered (error page, blank, outside). */
  async ensureInScope(fallback?: string): Promise<void> {
    if (inScope(this.currentUrl, this.cfg.scope)) return;
    const back = fallback || this.lastInScopeUrl || scopeRoot(this.cfg.scope);
    if (back) await this.navigate(back);
  }

  modesEnabled(): Mode[] {
    return ALL_MODES.filter((m) => this.cfg.modes.includes(m));
  }
}

const KEYS: Record<string, { code: string; keyCode: number; text?: string }> = {
  Enter: { code: "Enter", keyCode: 13, text: "\r" },
  Tab: { code: "Tab", keyCode: 9 },
  Escape: { code: "Escape", keyCode: 27 },
  Backspace: { code: "Backspace", keyCode: 8 },
  Delete: { code: "Delete", keyCode: 46 },
  ArrowDown: { code: "ArrowDown", keyCode: 40 },
  ArrowUp: { code: "ArrowUp", keyCode: 38 },
  ArrowLeft: { code: "ArrowLeft", keyCode: 37 },
  ArrowRight: { code: "ArrowRight", keyCode: 39 },
  Space: { code: "Space", keyCode: 32, text: " " },
  " ": { code: "Space", keyCode: 32, text: " " },
  PageDown: { code: "PageDown", keyCode: 34 },
  PageUp: { code: "PageUp", keyCode: 33 },
  Home: { code: "Home", keyCode: 36 },
  End: { code: "End", keyCode: 35 },
};

export function fieldName(c: { label: string; type: string; tag?: string }): string {
  const kind = c.tag === "textarea" || c.type === "textarea" ? "text area" : c.type === "select" || c.tag === "select" ? "dropdown" : "field";
  return c.label ? `${kind} "${c.label.slice(0, 50)}"` : `unlabelled ${c.type || "text"} ${kind}`;
}

export function shortUrl(url: string): string {
  try {
    const u = new URL(url);
    const s = u.pathname + u.search;
    return s.length > 90 ? s.slice(0, 87) + "…" : s;
  } catch {
    return url.slice(0, 90);
  }
}

function firstLine(s: string): string {
  return String(s).split("\n")[0]!.replace(/^Uncaught /, "").slice(0, 140);
}

export function withTimeout<T>(p: Promise<T>, ms: number, what = "operation"): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`${what} timed out after ${ms} ms`)), ms);
    p.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e) => {
        clearTimeout(t);
        reject(e);
      },
    );
  });
}

/** "/api/search?q" from "https://a.test/api/search?q=O%27Brien": the endpoint without volatile values. */
export function endpointPath(url: string): string {
  try {
    const u = new URL(url);
    const keys = [...new Set(u.searchParams.keys())];
    return u.pathname + (keys.length ? "?" + keys.join("&") : "");
  } catch {
    return url.slice(0, 90);
  }
}
