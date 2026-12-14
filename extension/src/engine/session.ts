// A test run against one tab: owns the CDP connection, listens to the page (exceptions, console, network), performs
// real input through CDP, keeps the steps-to-reproduce trail, records findings and coverage, and runs the modes.
import type { Action, ActionSummary, ButtonResult, CheckId, Finding, Mode, PageDigest, RunConfig, RunRecord, RunStatus, Severity, SurfaceMap } from "../shared/types.ts";
import { ALL_MODES, brainLabel } from "../shared/types.ts";
import { isSecurityFinding, summarizeAction, type Brain } from "./brain.ts";
import { MAX_REVIEWED } from "./claude.ts";
import { FindingStore } from "./dedupe.ts";
import { buildDigest, describeControl, PAGE_READER, sanitizeDigest, type PageInfo, type RawControl } from "./digest.ts";
import { buildStats, localSummary } from "./report.ts";
import { leaksStackTrace } from "./outcome.ts";
import { canReplay, isRisky, riskCategories } from "./risky.ts";
import { canonicalUrl, inScope, normalizeScope, sameOrigin, scopeRoot } from "./scope.ts";
import { endpointKey, type RecordedRequest } from "./apivariants.ts";
import { runExplore } from "./modes/explore.ts";
import { runRecon } from "./recon.ts";
import { runFunctional } from "./modes/functional.ts";
import { runUi } from "./modes/ui.ts";
import { runApi } from "./modes/api.ts";
import { runMonkey } from "./modes/monkey.ts";
import { runAudit } from "./modes/audit.ts";
import { runSecurity } from "./modes/security.ts";
import { login } from "./login.ts";
import { unsupportedBrowserText, USER_AGENTS } from "./siteaudit.ts";
import { GOAT_OVERLAY } from "./overlay.ts";
import { GQAT_LOGO_SMALL } from "../shared/logo-data.ts";
import { buildChecks, enrichFinding } from "./knowledge.ts";
import { compressible, lowerHeaders, type HeaderMap } from "./headers.ts";
import { hashParamNames, Pacer, redactText } from "./probes.ts";
import { trackerOf } from "./siteaudit.ts";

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
  /**
   * The subset of `exceptions` that is evidence the action broke *this site*: thrown from the site's own code, and
   * not already seen on this page before the window opened. Analytics, tag managers and chat widgets throw on their
   * own schedule, and a page that throws at rest throws during a test too; counting those makes every button and
   * every form submit look broken. Judge an action with this list; report the page's overall health with the other.
   */
  ownExceptions: string[];
  statuses: number[];
  requests: number;
  failures: string[];
  dialogs: string[];
  navigated: boolean;
  documentStatus?: number;
  popups: string[];
  blocked: string[];
  /** Every request URL started while the window was open. */
  urls: string[];
  /** HTTP statuses of the writes (POST, PUT, PATCH, DELETE) answered while the window was open. */
  writes: number[];
};

/** The main document of a page as the server sent it: status, headers (lower-case names) and TLS details. */
export type DocInfo = { url: string; status: number; mimeType: string; headers: HeaderMap; protocol?: string; security?: { protocol?: string; validTo?: number; subjectName?: string; issuer?: string }; at: number };

/** The answer to an in-page probe request (Session.probe). Bodies are only kept when asked for. */
export type ProbeResult = { status: number; type: string; headers: Record<string, string>; size: number; body: string; sig: boolean; marker: boolean; finalUrl: string; redirected: boolean; error?: string };

export type ProbeOptions = {
  method?: "GET" | "HEAD";
  credentials?: "omit" | "same-origin" | "include";
  redirect?: "follow" | "manual";
  /** Keep this many characters of the body in the result (default 0: none). */
  keepBody?: number;
  /** Regex source tested in the page against the first 4 KB of the body; only the boolean comes back. */
  signature?: string;
  /** Marker id: true when the HTML response contains a live element with data-nsp=<id> (unescaped reflection). */
  marker?: string;
  /** A page of the site being checked (recon), not a URL built with test input: it still counts as a page when visited. */
  asPage?: boolean;
  /** Rewrites the request in flight (CDP Fetch): a foreign Origin header, or another method (TRACE). */
  origin?: string;
  overrideMethod?: string;
  timeoutMs?: number;
};

type Watch = { status?: number; error?: string; done: boolean; headers?: HeaderMap };

/**
 * One page's load measurement. `load` and `ttfb` come from the browser's Navigation Timing; `requests` and `bytes`
 * from Resource Timing. `bytes` is short whenever a third-party host does not send Timing-Allow-Origin, so `sized`
 * records how many of the requests actually reported their size — the weight is only quoted when most of them did.
 */
type PageTiming = { url: string; load: number; ttfb: number; requests: number; bytes: number; sized: number };

type Waiter = { method: string; pred?: (p: any) => boolean; resolve: (p: any) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> };

export const VERSION = "1.0.0";
const MAX_SCREENSHOTS = 120;
// Security evidence shots (findings raised with `evidence`) get a higher ceiling so none are skipped (see addFinding).
const MAX_EVIDENCE_SHOTS = 320;
const REPLAY_HEADER = "X-Netras-Replay";
/** Console messages that report the site's own security policy doing its job, not a defect. */
/** Network errors from the scanning computer itself: sleep/suspend, no connection, a network change. */
const OWN_NETWORK_DOWN = /ERR_NETWORK_IO_SUSPENDED|ERR_INTERNET_DISCONNECTED|ERR_NETWORK_CHANGED|ERR_NETWORK_ACCESS_DENIED/;
/** The site's server could not be reached at all (down, overloaded, or a firewall dropping the scanner): one event
 * for the whole site, not a defect of each page that happened to be requested meanwhile. */
const SITE_UNREACHABLE = /ERR_CONNECTION_(TIMED_OUT|REFUSED|RESET|CLOSED|FAILED)|ERR_ADDRESS_UNREACHABLE|ERR_NAME_NOT_RESOLVED|ERR_TIMED_OUT|ERR_EMPTY_RESPONSE|ERR_SOCKET_NOT_CONNECTED/;
/** How long the run waits for an unreachable site to come back before it ends with the results so far. */
const SITE_WAIT_MS = 90_000;
/** Test markers GQAT puts in URLs it builds (probe payloads, lab paths). */
const CRAFTED_MARK = /nsp-[a-z0-9]{4,}|data-nsp|netras-nope|\/wstg\//i;
const BY_DESIGN_CONSOLE = /document.s frame is sandboxed and the .allow-scripts. permission is not set/i;

const MODE_ORDER: Mode[] = ["explore", "functional", "ui", "api", "audit", "security", "monkey"];
// `security` now runs ~55 checks (v1.1 VAPT plus the WSTG registry), so it earns the largest share of the budget.
const MODE_WEIGHT: Record<Mode, number> = { explore: 3, functional: 3, ui: 2, api: 2, monkey: 2, audit: 4, security: 7 };
/** Checks a mode feeds just by running (audit and security mark theirs as each one completes). */
const MODE_CHECKS: Partial<Record<Mode, CheckId[]>> = { explore: ["broken-links", "buttons"], functional: ["input-validation"], ui: ["responsive"] };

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
  /** Fields that did not end up holding what was typed (no focus, or the page changed the value). A form attempt with
   * a failed field is not judged: its outcome says nothing about the form. */
  typeFailures = 0;
  /** The test account the run is signed in as (role), or null. */
  signedInAs: string | null = null;
  /** The user agent the run presents ("" = the browser's own); Chrome's when the site turns the scanning browser away. */
  baseUserAgent = "";
  /** Path of the page the password was typed into: landing there again means the session ended. */
  loginPath: string | null = null;
  private signingIn = false;
  private relogins = 0;
  /** Discovered in-scope pages not yet visited, with how to reach them. */
  /**
   * Pages waiting to be explored. `url` is the address as the site wrote it, which is what gets opened; `key` is
   * its canonical form, which is what decides "have we been here already". The two are kept apart because
   * normalizing an address can change what a server returns (a trailing slash, above all).
   */
  readonly queue: { url: string; key: string; from?: { page: string; text: string } }[] = [];
  readonly seenUrls = new Set<string>();
  /** In-scope URLs whose hash route carries query parameters ("#/search?q=…"); canonical URLs drop the hash. */
  readonly hashRoutes = new Set<string>();
  /** Main documents seen, by canonical URL (headers and TLS for the audit). */
  readonly docs = new Map<string, DocInfo>();
  /** Pages that answered 429 (reported once in the log, never as a defect). */
  private readonly rateLimited = new Set<string>();
  private readonly offlineNoted = new Set<string>();
  /** URLs GQAT built itself (probes with test input): not links a user could follow. */
  private readonly crafted = new Set<string>();
  /** Large text responses served without compression. */
  readonly uncompressed = new Map<string, { url: string; type: string; mime: string; size: number }>();
  /** http:// subresources requested by https pages ("page → resource"). */
  readonly mixedContent = new Set<string>();
  /** Requests to known analytics/advertising trackers. */
  readonly trackerRequests: { url: string; tracker: string; page: string; at: number }[] = [];
  /** Redirects seen: from URL → status and Location. */
  readonly redirects = new Map<string, { status: number; location: string }>();
  /** Checks that executed, and notes on how (for record.checks). */
  readonly checksRun = new Set<CheckId>();
  /** What each test mode did: actions, distinct pages and seconds, for the report's per-mode table. */
  readonly modeActivity: Partial<Record<Mode, { actions: number; pages: Set<string>; seconds: number }>> = {};
  readonly checkNotes: Partial<Record<CheckId, string>> = {};
  /** Checks that ran but did not finish, so the report never shows them as passed. */
  readonly checksPartial = new Set<CheckId>();
  /** Every button pressed or skipped, by page + label. */
  readonly buttons = new Map<string, ButtonResult>();
  /** Page facts collected by the audit (pagesnap.ts), shared with the security mode. */
  readonly snapshots = new Map<string, unknown>();
  /** Out-of-scope main-frame navigations allowed once (the HTTP→HTTPS redirect check). */
  readonly allowNavOnce = new Set<string>();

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
  /** Evidence screenshots are serialised through this chain so a burst (end of the security mode) never saturates
   * the debugger; ordinary findings' screenshots stay independent so they don't slow the engine. */
  private evidenceChain: Promise<unknown> = Promise.resolve();
  /** Shots that scroll to an element take turns too: two of them at once would each scroll the page away from the other. */
  private focusChain: Promise<unknown> = Promise.resolve();
  /** The control GQAT last clicked, typed into or submitted: what a finding raised just after it is about. */
  private lastTarget?: { id: string; url: string; at: number };
  /** Every screenshot capture still in flight; awaited before detach so late findings keep their evidence shot. */
  private readonly pendingShots = new Set<Promise<unknown>>();
  private timedPages = new Set<string>();
  /**
   * One load measurement per page, judged together at the end of the run (see reportSlowPages). Judging a page the
   * moment it is measured cannot tell "this page is slow" from "this connection is slow", because the only baseline
   * is the rest of the same scan.
   */
  private pageTimings: PageTiming[] = [];
  /** Exception texts already seen on each page, so one that was throwing before an action is not blamed on it. */
  private readonly exceptionsSeen = new Map<string, Set<string>>();
  private judgedPages = new Set<string>();
  private pullingBack = false;
  private startMs = 0;
  private secrets: string[];
  private lastUpdate = 0;
  /** GQAT is drawn on the tested page (cfg.showSpider; on unless turned off). */
  private spiderOn = false;
  private lastHud = 0;
  private pacer = new Pacer(4);
  private probeOverrides = new Map<string, { origin?: string; method?: string }>();
  private watch = new Map<string, Watch>();
  private watchById = new Map<string, Watch>();
  private pendingText = new Map<string, { url: string; type: string; mime: string; encoded: boolean }>();
  private finished?: Promise<RunRecord>;
  /** The application map recon built, and where recon is. */
  map: SurfaceMap | undefined;
  private reconState: RunStatus["recon"];
  /** Resolves when the tester has reviewed the map (or the review timed out, or the run stopped). */
  private approveReview: (() => void) | null = null;
  private stopSignal: Promise<never>;
  private rejectStop: (e: Error) => void = () => {};

  constructor(cfg: RunConfig, cdp: CdpTransport, brain: Brain, hooks: SessionHooks = {}) {
    const scope = normalizeScope(cfg.scope);
    this.cfg = { ...cfg, scope, modes: MODE_ORDER.filter((m) => cfg.modes.includes(m)), minutes: Math.max(0.5, Math.min(180, cfg.minutes || 15)) };
    this.runId = "run-" + new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14) + "-" + Math.random().toString(36).slice(2, 7);
    this.cdp = cdp;
    this.brain = brain;
    this.hooks = hooks;
    this.secrets = cfg.accounts.map((a) => a.password).filter(Boolean);
    this.spiderOn = cfg.showSpider !== false;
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
    this.approveReview?.();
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
    let end = this.startMs + this.cfg.minutes * 60_000;
    // The time budget is a hard limit: stop wherever the engine is. (Time spent waiting for the map review is not
    // counted: the watchdog is moved on by that much.)
    let watchdog = setTimeout(() => this.stop("time"), end - Date.now() + 1000);
    this.say(`Run ${this.runId} started: scope ${this.cfg.scope.join(", ")}. Modes ${this.cfg.modes.join(", ")}; ${this.cfg.minutes} min. Safety ${this.cfg.safety}. Brain ${brainLabel(this.brain.name, this.brain.model)}.`);
    // Only Exploratory QA (actions, page reviews) and Security (finding pages to test, reviewing findings) ask the
    // brain during the scan; the other modes run built-in checks. Say so, or a tester watching their AI bill sees
    // nothing happen and reasonably thinks the brain is not being used.
    if (this.brain.name !== "local" && !this.cfg.modes.includes("explore") && !this.cfg.modes.includes("security")) {
      this.say("The AI brain works during a scan only in Exploratory QA and Security, and neither is selected: the selected modes run built-in checks, and the AI writes the summary at the end.");
    }
    try {
      await this.init();
      const start = inScope(this.currentUrl, this.cfg.scope) ? this.currentUrl : scopeRoot(this.cfg.scope);
      if (!start) throw new Error("scope is empty or invalid");
      if (canonicalUrl(start) !== canonicalUrl(this.currentUrl)) await this.navigate(start);
      else await this.arrive();
      this.lastInScopeUrl = start;
      this.seenUrls.add(canonicalUrl(start));
      await this.checkTurnedAway(start);
      // With a test account every mode tests the signed-in application, not just its login page.
      const acct = this.cfg.accounts[0];
      if (acct) {
        this.signingIn = true;
        const ok = await login(this, acct).finally(() => (this.signingIn = false));
        if (ok) await this.navigate(start);
        else this.say("Continuing without signing in: only pages visible to visitors are tested.");
      }
      // Recon first: map the whole application (read-only), so every mode works from the full list of pages and
      // endpoints, not only what its own crawling happens to reach.
      const reconBudget = Math.min(120_000, Math.max(20_000, (end - Date.now()) * 0.2));
      this.reconState = "mapping";
      this.update(true);
      try {
        this.map = await runRecon(this, Date.now() + reconBudget);
      } catch (e) {
        if (e instanceof StopError || this.stopped) throw new StopError();
        this.say(`Recon hit an internal problem and moved on: ${(e as Error).message}`);
      }
      this.reconState = "done";
      if (this.map && this.cfg.reviewMap !== false) {
        const paused = await this.waitForReview();
        end += paused;
        clearTimeout(watchdog);
        watchdog = setTimeout(() => this.stop("time"), end - Date.now() + 1000);
      }
      this.check();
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
        const activity = (this.modeActivity[mode] ??= { actions: 0, pages: new Set<string>(), seconds: 0 });
        const [actionsBefore, modeStart] = [this.actions, Date.now()];
        this.trailPrefix = this.signInSteps();
        for (const c of MODE_CHECKS[mode] ?? []) this.checksRun.add(c);
        this.say(`Mode ${mode} started (${Math.round((deadline - Date.now()) / 1000)} s).`);
        this.update(true);
        try {
          if (mode === "explore") await runExplore(this, deadline);
          else if (mode === "functional") await runFunctional(this, deadline);
          else if (mode === "ui") await runUi(this, deadline);
          else if (mode === "api") await runApi(this, deadline);
          else if (mode === "audit") await runAudit(this, deadline);
          else if (mode === "security") await runSecurity(this, deadline);
          else await runMonkey(this, deadline);
        } catch (e) {
          if (e instanceof StopError || this.stopped) throw new StopError();
          this.say(`Mode ${mode} hit an internal problem and moved on: ${(e as Error).message}`);
        } finally {
          activity.actions += this.actions - actionsBefore;
          activity.seconds += Math.round((Date.now() - modeStart) / 1000);
        }
        await this.send("Emulation.clearDeviceMetricsOverride").catch(() => {});
        this.allowNavOnce.clear();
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

  /**
   * Waits for the tester to review the application map in the panel and press "Start testing". Continues on its own
   * after five minutes, so an unattended run is not left waiting. Returns how long it waited (not counted as test time).
   */
  private async waitForReview(): Promise<number> {
    const t0 = Date.now();
    this.reconState = "review";
    this.say("Recon finished. The application map is in the Live tab: review it and press Start testing (testing starts by itself in 5 minutes).");
    this.update(true);
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        this.say("No review after 5 minutes: testing starts now.");
        resolve();
      }, 5 * 60_000);
      this.approveReview = () => {
        clearTimeout(timer);
        resolve();
      };
    });
    this.approveReview = null;
    this.reconState = "done";
    if (!this.stopped) this.say("Map reviewed: testing starts.");
    this.update(true);
    return Date.now() - t0;
  }

  /** The tester reviewed the map: start testing. */
  continueAfterReview(): boolean {
    if (!this.approveReview) return false;
    this.approveReview();
    return true;
  }

  /** True when an AI brain (Claude with the tester's key, or the GQAT server) is answering, not the built-in rules. */
  get usesAi(): boolean {
    return this.brain.name !== "local";
  }

  /**
   * Asks the AI brain for a second opinion on each security finding, from the evidence the run recorded, and labels
   * the finding with it. Nothing is added, removed or re-graded: a "doubtful" finding stays in the report, labelled,
   * for a person to check. Runs after the scan, so it takes none of the modes' time.
   */
  private async reviewSecurityFindings(): Promise<void> {
    if (!this.brain.review) return;
    const security = this.store.list.filter(isSecurityFinding);
    if (!security.length) return;
    const n = Math.min(security.length, MAX_REVIEWED);
    this.say(`Asking the AI brain to review ${n} security finding${n === 1 ? "" : "s"} against their evidence…`);
    try {
      const reviews = await withTimeout(this.brain.review(this.runId, security), 60_000, "security review");
      for (const f of security) {
        const r = reviews.get(f.id);
        if (r) f.aiReview = r;
      }
      if (!reviews.size) return void this.say("The AI review of the security findings returned nothing usable. They are reported without it.");
      const count = (v: string) => [...reviews.values()].filter((r) => r.verdict === v).length;
      this.say(`AI review of security findings: ${count("confirmed")} confirmed by their evidence, ${count("likely")} likely, ${count("doubtful")} doubtful (labelled in the report: check those by hand).`);
    } catch (e) {
      this.say(`The AI review of the security findings did not finish (${(e as Error).message}). They are reported without it.`);
    }
  }

  private async finish(): Promise<RunRecord> {
    this.state = "stopping";
    this.reportOutages();
    this.reportSlowPages();
    this.unsub();
    // Let in-flight evidence screenshots finish before the CDP session goes away, so late findings keep their shot.
    if (this.pendingShots.size) await withTimeout(Promise.allSettled([...this.pendingShots]), 45000, "screenshots").catch(() => {});
    this.stopped = true;
    await this.cdp.detach().catch(() => {});
    const endedAt = new Date().toISOString();
    await this.reviewSecurityFindings();
    const findings = this.store.final();
    let checks: RunRecord["checks"] = [];
    try {
      checks = buildChecks(findings, this.checksRun, this.checkNotes, this.checksPartial);
    } catch (e) {
      this.say(`Could not summarise the checks: ${(e as Error).message}`);
    }
    const stats = buildStats(findings, { actions: this.actions, pages: this.pages.size, endpoints: this.endpoints.size, durationSeconds: (Date.now() - this.startMs) / 1000 });
    let summary = "";
    // Claude writing a summary of many findings can take longer than the service does: give it the time, and say
    // when the built-in summary had to stand in, rather than swap it in silently.
    const summaryMs = this.brain.name === "claude" ? 75_000 : 20_000;
    try {
      summary = (await withTimeout(this.brain.report(this.runId, findings, stats, this.cfg.scope), summaryMs)).summary;
    } catch {
      summary = localSummary(findings, stats, this.cfg.scope);
      if (this.brain.name !== "local") this.say(`The AI brain did not write the summary within ${summaryMs / 1000} s, so the built-in summary is used.`);
    }
    const served = this.brain.served;
    if (served) {
      const reviewed = served.review ? `, the security review` : "";
      this.say(`AI brain used: ${served.decide} action decision(s), ${served.judge} page review(s)${reviewed}, ${served.report ? "and the summary" : "not the summary"}.`);
    }
    const usage = this.brain.usageReport?.();
    if (usage) this.say(usage);
    const record: RunRecord = {
      id: this.runId,
      tool: "GQAT",
      version: VERSION,
      startedAt: this.startedAt,
      endedAt,
      config: { ...this.cfg, accounts: this.cfg.accounts.map((a) => ({ role: a.role, loginUrl: a.loginUrl, username: a.username })) },
      brain: this.brain.name,
      ...(this.brain.model ? { brainModel: this.brain.model } : {}),
      summary,
      stats,
      coverage: { pages: [...this.pages], endpoints: [...this.endpoints.keys()], externalLinks: [...this.externalLinks], skippedRisky: [...this.skippedRisky], buttons: [...this.buttons.values()] },
      checks,
      ...(this.map ? { map: this.map } : {}),
      modeActivity: Object.fromEntries(Object.entries(this.modeActivity).map(([m, a]) => [m, { actions: a!.actions, pages: a!.pages.size, seconds: a!.seconds }])),
      findings,
      log: [...this.log],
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
    return { state: this.state, startedAt: this.startedAt || undefined, actions: this.actions, pages: this.pages.size, findings, currentMode: this.currentMode, log: this.log.slice(-200), recon: this.reconState, map: this.map };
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
    if (this.spiderOn && now - this.lastHud > 1500) {
      this.lastHud = now;
      const sev: Record<string, number> = {};
      for (const f of this.store.list) sev[f.severity] = (sev[f.severity] ?? 0) + 1;
      this.spider(`hud(${JSON.stringify({ mode: this.currentMode ?? "starting", pages: this.seenUrls.size, actions: this.actions, sev, elapsed: Math.round((now - this.startMs) / 1000), total: this.cfg.minutes * 60 })})`);
    }
    if (!force && now - this.lastUpdate < 300) return;
    this.lastUpdate = now;
    try {
      this.hooks.onUpdate?.(this);
    } catch {
      /* the panel may be closed */
    }
  }

  /**
   * A site that answers the scanning browser (Firefox, say) with "browser not supported" leaves nothing to test: say so,
   * report it (the site audit's browser check reports it when it runs), and present as Chrome for the rest of the run.
   */
  private async checkTurnedAway(start: string): Promise<void> {
    const page = await this.evaluate<{ text: string; ua: string }>("({ text: (document.body && document.body.innerText || '').slice(0, 20000), ua: navigator.userAgent })").catch(() => null);
    const blocked = page && unsupportedBrowserText(page.text);
    if (!page || !blocked) return;
    const name = /Firefox\//.test(page.ua) ? "Firefox" : /Edg\//.test(page.ua) ? "Edge" : "this browser";
    const chrome = USER_AGENTS[0]!;
    const ok = await this.send("Emulation.setUserAgentOverride", { userAgent: chrome.ua, platform: chrome.platform }).then(
      () => true,
      () => false,
    );
    if (!ok) {
      this.say(`${shortUrl(start)} turns ${name} away ("${blocked.slice(0, 80)}") and the browser cannot present as another one: only that page can be tested.`);
      return;
    }
    this.baseUserAgent = chrome.ua;
    this.say(`${shortUrl(start)} turns ${name} away ("${blocked.slice(0, 80)}"). The scan continues presenting as Chrome so the site can be tested.`);
    if (!this.cfg.modes.includes("audit")) {
      this.addFinding({ severity: "major", kind: "browser-blocked", title: `${shortUrl(start)} blocks ${name}: ${blocked.slice(0, 90)}`, detail: `Opened in ${name}, ${shortUrl(start)} shows "${blocked}" instead of the site. Visitors using ${name} cannot use it.`, url: start, expectation: `Observe in ${name}: ${blocked}` });
    }
    await this.navigate(start);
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
    if (this.spiderOn) {
      const source = `(${GOAT_OVERLAY.toString()})(${JSON.stringify(GQAT_LOGO_SMALL)})`;
      await this.send("Page.addScriptToEvaluateOnNewDocument", { source }).catch(() => (this.spiderOn = false));
      if (this.spiderOn) await this.cdp.send("Runtime.evaluate", { expression: source }).catch(() => {});
    }
    // XHR/Fetch are always intercepted: below "full" the safety net checks their methods, and probes are rewritten in flight.
    const patterns: Record<string, unknown>[] = [{ urlPattern: "*", resourceType: "Document", requestStage: "Request" }, { urlPattern: "*", resourceType: "XHR", requestStage: "Request" }, { urlPattern: "*", resourceType: "Fetch", requestStage: "Request" }];
    if (this.cfg.safety !== "full") patterns.push({ urlPattern: "*", resourceType: "Other", requestStage: "Request" });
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
          if (text && !/netras|gqat/i.test(text)) this.addFinding({ mode: this.currentMode, severity: "minor", kind: "console-error", title: `Console error: ${firstLine(text)}`, detail: `The page logged an error to the console: ${text}`, screenshot: false });
        }
        break;
      case "Log.entryAdded": {
        const e = p.entry;
        // A sandboxed document blocking scripts is the server's own security policy at work (typical for API responses
        // and downloads opened as a page), not a fault in the site.
        if (e.level === "error" && e.source !== "network" && e.source !== "violation" && e.source !== "intervention" && !BY_DESIGN_CONSOLE.test(e.text ?? "")) {
          this.addFinding({ mode: this.currentMode, severity: "minor", kind: "console-error", title: `Console error: ${firstLine(e.text)}`, detail: `The browser reported: ${e.text}${e.url ? ` (${e.url})` : ""}`, screenshot: false });
        }
        break;
      }
      case "Network.requestWillBeSent": {
        const r = p.request;
        if (p.redirectResponse) {
          const loc = p.redirectResponse.headers ? lowerHeaders(p.redirectResponse.headers)["location"] : undefined;
          let location = r.url;
          try {
            if (loc) location = new URL(loc, p.redirectResponse.url).toString();
          } catch {
            /* keep the next request's URL */
          }
          this.redirects.set(p.redirectResponse.url, { status: p.redirectResponse.status, location });
          if (this.redirects.size > 500) this.redirects.delete(this.redirects.keys().next().value!);
        }
        const watched = this.watchById.get(p.requestId) ?? this.watch.get(r.url);
        if (watched) this.watchById.set(p.requestId, watched);
        const replay = !!watched || !!(r.headers && (r.headers[REPLAY_HEADER] || r.headers[REPLAY_HEADER.toLowerCase()]));
        this.inflight.set(p.requestId, { url: r.url, type: p.type, at: Date.now(), method: r.method, replay });
        this.requestInfo.set(p.requestId, { url: r.url, method: r.method, type: p.type, replay });
        if (this.requestInfo.size > 3000) this.requestInfo.delete(this.requestInfo.keys().next().value!);
        for (const w of this.windows) {
          w.requests++;
          if (w.urls.length < 500) w.urls.push(r.url);
        }
        if (!replay) {
          const tracker = trackerOf(r.url);
          if (tracker && this.trackerRequests.length < 300) this.trackerRequests.push({ url: r.url, tracker, page: this.currentUrl, at: Date.now() });
          if (p.type !== "Document" && /^http:/i.test(r.url) && /^https:/i.test(this.currentUrl) && inScope(this.currentUrl, this.cfg.scope) && this.mixedContent.size < 100) this.mixedContent.add(`${canonicalUrl(this.currentUrl)} → ${r.url}`);
        }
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
        const wt = this.watchById.get(p.requestId);
        if (wt) {
          if (method === "Network.loadingFailed" && !wt.done) {
            wt.error = p.blockedReason ? `blocked (${p.blockedReason})` : p.errorText;
            wt.done = true;
          }
          this.watchById.delete(p.requestId);
        }
        const pt = this.pendingText.get(p.requestId);
        if (pt) {
          this.pendingText.delete(p.requestId);
          const size = Number(p.encodedDataLength ?? 0);
          if (method === "Network.loadingFinished" && !pt.encoded && size > 10240 && this.uncompressed.size < 100) this.uncompressed.set(canonicalUrl(pt.url), { url: pt.url, type: pt.type, mime: pt.mime, size });
        }
        if (method === "Network.loadingFailed" && p.blockedReason === "mixed-content") {
          const inf = this.requestInfo.get(p.requestId);
          if (inf && this.mixedContent.size < 100) this.mixedContent.add(`${canonicalUrl(this.currentUrl)} → ${inf.url} (blocked by the browser)`);
        }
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
        if (this.allowNavOnce.has(url) && method === "GET") {
          this.allowNavOnce.delete(url);
          await this.send("Fetch.continueRequest", { requestId: p.requestId });
          return;
        }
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
      const hdrs = (p.request.headers ?? {}) as Record<string, string>;
      const pid = hdrs[REPLAY_HEADER] ?? hdrs[REPLAY_HEADER.toLowerCase()];
      const ov = pid ? this.probeOverrides.get(pid) : undefined;
      if (ov && inScope(url, this.cfg.scope)) {
        const headers = Object.entries(hdrs)
          .filter(([k]) => !(ov.origin && k.toLowerCase() === "origin"))
          .map(([name, value]) => ({ name, value: String(value) }));
        if (ov.origin) headers.push({ name: "Origin", value: ov.origin });
        await this.send("Fetch.continueRequest", { requestId: p.requestId, headers, ...(ov.method ? { method: ov.method } : {}) });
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
    // Whose code threw: the reported script, or failing that the first script in the stack (a tag manager's inline
    // code reports no url of its own, but its stack names it).
    const source = /^https?:\/\//.test(d.url ?? "") ? (d.url as string) : (/(https?:\/\/[^\s)]+)/.exec(desc)?.[1] ?? this.currentUrl);
    const own = inScope(source, this.cfg.scope);
    const page = canonicalUrl(this.currentUrl);
    let seen = this.exceptionsSeen.get(page);
    if (!seen) this.exceptionsSeen.set(page, (seen = new Set()));
    const repeat = seen.has(head);
    seen.add(head);
    for (const w of this.windows) {
      w.exceptions.push(head);
      if (own && !repeat) w.ownExceptions.push(head);
    }
    // Rejections caused by the safety net blocking a write are expected, not defects.
    if (/Failed to fetch|NetworkError|ERR_BLOCKED_BY_CLIENT/i.test(desc) && [...this.windows].some((w) => w.blocked.length)) return;
    const where = d.url ? ` at ${shortUrl(d.url)}:${(d.lineNumber ?? 0) + 1}:${(d.columnNumber ?? 0) + 1}` : "";
    const stack = desc.split("\n").slice(1, 4).join(" ").trim();
    // A third party's script failing is worth knowing, but it is not a defect in the page's own code and must not
    // outrank the site's real bugs: the title says whose it is and the severity steps down.
    const thirdParty = !own ? ` (third-party script: ${new URL(source).host})` : "";
    this.addFinding({
      mode: this.currentMode,
      severity: own ? "major" : "minor",
      kind: "js-exception",
      title: `Uncaught exception${thirdParty}: ${head}`,
      detail: `The page threw an uncaught JavaScript exception${where}: ${head}.${stack ? " Stack: " + stack.slice(0, 300) : ""}${own ? "" : ` The failing code is served by ${new URL(source).host}, not by this site: fix it where that script is configured (a tag manager, an analytics or chat provider), or stop loading it.`}`,
      expectation: `Observe the uncaught ${head.split(":")[0]} in the browser console (DevTools > Console).`,
    });
  }

  private onResponse(p: any): void {
    const r = p.response;
    const status: number = r.status;
    const info = this.requestInfo.get(p.requestId);
    if (info) info.status = status;
    const wt = this.watchById.get(p.requestId);
    if (wt && !wt.done) {
      wt.status = status;
      wt.headers = lowerHeaders(r.headers);
      wt.done = true;
    }
    if (p.type === "Document" && p.frameId === this.mainFrameId && /^https?:/.test(r.url)) {
      const sd = r.securityDetails;
      this.docs.set(canonicalUrl(r.url), { url: r.url, status, mimeType: r.mimeType ?? "", headers: lowerHeaders(r.headers), protocol: r.protocol, security: sd ? { protocol: sd.protocol, validTo: sd.validTo, subjectName: sd.subjectName, issuer: sd.issuer } : undefined, at: Date.now() });
      if (this.docs.size > 1000) this.docs.delete(this.docs.keys().next().value!);
    }
    if (!info?.replay && status === 200 && ["Document", "Script", "Stylesheet"].includes(p.type) && inScope(r.url, this.cfg.scope) && compressible(r.mimeType ?? "")) {
      this.pendingText.set(p.requestId, { url: r.url, type: p.type, mime: r.mimeType, encoded: !!lowerHeaders(r.headers)["content-encoding"] });
      if (this.pendingText.size > 500) this.pendingText.delete(this.pendingText.keys().next().value!);
    }
    if (info?.replay) return;
    for (const w of this.windows) {
      w.statuses.push(status);
      if (info && !/^(GET|HEAD|OPTIONS)$/.test(info.method)) w.writes.push(status);
      if (p.type === "Document" && p.frameId === this.mainFrameId) w.documentStatus = status;
    }
    if (status < 400) return;
    const url: string = r.url;
    if (/\/favicon\.ico($|\?)/.test(url)) return;
    // 429 means the site's rate limit stopped the scan's own repeated requests: the link works, GQAT was too fast.
    if (status === 429) {
      if (!this.rateLimited.has(canonicalUrl(url))) {
        this.rateLimited.add(canonicalUrl(url));
        this.say(`Rate limited (HTTP 429) on ${shortUrl(url)}: the site slowed the scan down. Not counted as a defect.`);
      }
      return;
    }
    const method = info?.method ?? "GET";
    if (p.type === "Document" && p.frameId === this.mainFrameId) {
      const path = shortUrl(url);
      // A URL GQAT built with test input (a probe marker or payload) is not a link on the site: refusing it with
      // a 4xx is the right answer. A 5xx from it is still a server fault.
      if (status < 500 && this.isCrafted(url)) return;
      // 405 Method Not Allowed to anything but a GET is a form posting where the server wants a different method:
      // the address itself is fine, and calling it a broken link is wrong. (A GET that gets 405 is still reported.)
      if (status === 405 && method !== "GET") return;
      // GQAT has already opened this address and got a page: whatever this response is, the link is not dead.
      // Without this, one rejected form post turns the home page into a "broken link".
      if (status < 500 && this.pages.has(canonicalUrl(url))) return;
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

  /** The tester's own computer or connection failed (it slept, went offline, changed network), not the site.
   * Logged once per kind and never reported as a defect. */
  private offline(errorText: string): boolean {
    if (!OWN_NETWORK_DOWN.test(errorText)) return false;
    if (!this.offlineNoted.has(errorText)) {
      this.offlineNoted.add(errorText);
      this.say(`The computer running the scan lost its network (${errorText}): requests made meanwhile are not counted as defects. Keep the computer awake for a complete run.`);
    }
    return true;
  }

  /** Times the site could not be reached, for the one finding that describes them (written when the run ends). */
  private outages: { error: string; url: string; from: number; to?: number; failed: number }[] = [];

  /** True while the site is unreachable (an outage that has not ended). */
  get unreachable(): boolean {
    const o = this.outages[this.outages.length - 1];
    return !!o && o.to === undefined;
  }

  private noteUnreachable(errorText: string, url: string): void {
    const o = this.outages[this.outages.length - 1];
    if (o && o.to === undefined) {
      o.failed++;
      return;
    }
    this.outages.push({ error: errorText, url, from: Date.now(), failed: 1 });
    this.say(`The site stopped answering (${errorText} on ${shortUrl(url)}). Requests that fail meanwhile are one event, not a defect per page.`);
  }

  /**
   * Waits for the site to answer again, trying `url` with growing pauses. Returns true when it is back; after
   * SITE_WAIT_MS without an answer the run ends with the results so far (testing a site that is down finds nothing).
   */
  private async waitForSite(url: string): Promise<boolean> {
    const o = this.outages[this.outages.length - 1];
    if (!o || o.to !== undefined) return true;
    const giveUp = o.from + SITE_WAIT_MS;
    for (let pause = 5000; Date.now() < giveUp; pause = Math.min(pause * 2, 20000)) {
      await this.sleep(Math.min(pause, Math.max(0, giveUp - Date.now())));
      this.check();
      const r = await this.send<{ errorText?: string }>("Page.navigate", { url }).catch((e) => ({ errorText: String((e as Error).message) }));
      if (!r.errorText || !SITE_UNREACHABLE.test(r.errorText)) {
        o.to = Date.now();
        this.say(`The site answers again after ${Math.round((o.to - o.from) / 1000)} s. The scan carries on.`);
        return true;
      }
    }
    this.say(`The site has not answered for ${Math.round(SITE_WAIT_MS / 1000)} s. Ending the scan with the results so far.`);
    this.stop("error");
    return false;
  }

  /** One finding for all the times the site could not be reached. */
  private reportOutages(): void {
    if (!this.outages.length) return;
    const first = this.outages[0]!;
    const total = this.outages.reduce((n, o) => n + ((o.to ?? Date.now()) - o.from), 0);
    const failed = this.outages.reduce((n, o) => n + o.failed, 0);
    const ended = this.outages.every((o) => o.to !== undefined);
    this.addFinding({
      severity: "info",
      kind: "site-unreachable",
      title: `The site stopped answering during the scan (${first.error.replace(/^net::/, "")})`,
      detail: `${this.outages.length === 1 ? "Once" : `${this.outages.length} times`}, for ${Math.round(total / 1000)} s in all, ${new URL(first.url).host} did not answer at all (${first.error}); ${failed} request(s) failed meanwhile and are not listed one by one. ${ended ? "It came back each time." : "It had not come back when the scan ended, so the remaining checks did not run."} Usual causes: the server went down or was overloaded, or a firewall or rate limiter blocked the scanning computer. If the scan itself caused it, the server may need protection against bursts of requests.`,
      url: first.url,
      screenshot: false,
      expectation: `Observe that ${shortUrl(first.url)} does not answer (${first.error}).`,
    });
  }

  /**
   * Load times, judged once at the end against the rest of the same scan.
   *
   * A single page's wall-clock load time is not a property of the site alone: it also carries the connection, the
   * machine and the empty cache of whatever computer ran the scan, plus a little of the scanner itself (every
   * request is paused and resumed through the debugger). The one baseline that cancels all of that is the other
   * pages measured in the same run on the same connection. So:
   *   - when every page is slow, that is one finding about the site (or about the tester's line), not forty;
   *   - when one page is far slower than its neighbours, that is a real outlier and worth reporting.
   * Under five measured pages there is no usable baseline, and the absolute 3 s target is used as before.
   */
  private reportSlowPages(): void {
    const timings = this.pageTimings;
    if (!timings.length) return;
    const sec = (ms: number) => (Math.max(0, ms) / 1000).toFixed(1);
    const mb = (bytes: number) => (bytes / 1_048_576).toFixed(1);
    const sorted = [...timings].sort((a, b) => a.load - b.load);
    const mid = (xs: number[]) => xs.slice().sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
    const median = mid(timings.map((t) => t.load));
    const n = timings.length;
    const baseline = n >= 5;
    // How much of the page weight the browser was allowed to see (cross-origin responses without
    // Timing-Allow-Origin report no size), so a figure is only quoted when most of it was visible.
    const weight = (t: PageTiming) =>
      `${t.requests} request${t.requests === 1 ? "" : "s"}${t.sized >= t.requests * 0.6 && t.bytes > 0 ? ` and ${mb(t.bytes)} MB` : ""}`;
    const measuredHow =
      "Measured on the computer that ran the scan, over its connection, with an empty cache and the scanner attached to the browser (which adds a little to every request). A visitor on a faster line, or returning with the page already cached, will see less. Confirm with Lighthouse or PageSpeed Insights before handing this to a developer.";

    // The whole site is slow: one finding, and say plainly that a slow connection looks exactly like this.
    // The bar is higher than the 3 s target for a single page: a claim about the whole site, made from one
    // machine on one connection, has to be clearly beyond doubt before it is worth a reader's time.
    if (baseline && median > 5000) {
      const slowest = sorted.slice(-3).reverse();
      this.addFinding({
        severity: median > 8000 ? "major" : "minor",
        kind: "slow-page",
        title: `The whole site is slow: the middle page of ${n} took ${sec(median)} s to load`,
        detail: `Every page measured in this scan was slow, rather than one in particular. The middle page finished in ${sec(median)} s (fastest ${sec(sorted[0]!.load)} s, slowest ${sec(sorted[sorted.length - 1]!.load)} s), and the server typically started answering in ${sec(mid(timings.map((t) => t.ttfb)))} s. Because they are all slow together, the connection of the computer that ran the scan would produce the same result: re-run from another network, or check two or three of these pages with Lighthouse, before treating it as a defect of the site. ${measuredHow}`,
        url: slowest[0]!.url,
        steps: [`Open ${slowest[0]!.url}`, `Observe that loading takes about ${sec(slowest[0]!.load)} s (DevTools > Network shows the timing).`, `The same is true of the other pages, for example ${slowest.slice(1).map((t) => shortUrl(t.url)).join(" and ") || "the rest of the site"}.`],
        screenshot: false,
      });
      return;
    }

    // Otherwise: the pages that stand out against their neighbours.
    const outliers = sorted
      .filter((t) => t.load > 3000 && (!baseline || t.load > median * 1.6))
      .reverse();
    for (const t of outliers.slice(0, 10)) {
      const major = t.load > 8000 && (!baseline || t.load > median * 2.2);
      const comparison = baseline
        ? `Other pages in this scan finished in ${sec(median)} s (middle of ${n}), so this one takes about ${(t.load / median).toFixed(1)} times as long as the rest of the site.`
        : `Only ${n} page${n === 1 ? "" : "s"} could be timed in this scan, which is too few to compare against, so this is measured against the usual 3 s target rather than against the site itself.`;
      this.addFinding({
        severity: major ? "major" : "minor",
        kind: "slow-page",
        title: `Slow page: ${shortUrl(t.url)} took ${sec(t.load)} s to load`,
        detail: `The server started answering in ${sec(t.ttfb)} s. Everything else on the page then took ${sec(t.load - t.ttfb)} s to arrive and render, ${sec(t.load)} s in all, across ${weight(t)}. ${comparison} ${measuredHow}`,
        url: t.url,
        steps: [`Open ${t.url}`, `Observe that loading takes about ${sec(t.load)} s (DevTools > Network shows the timing).`],
        screenshot: false,
      });
    }
    if (outliers.length > 10) this.say(`${outliers.length - 10} more pages were slower than the rest of the site. The ten slowest are reported.`);
  }

  private onLoadingFailed(p: any): void {
    const info = this.requestInfo.get(p.requestId);
    if (!info || info.replay || p.canceled || p.blockedReason) return;
    if (/ERR_BLOCKED_BY_CLIENT|ERR_ABORTED|ERR_CACHE_MISS/.test(p.errorText)) return;
    if (this.offline(p.errorText)) return;
    for (const w of this.windows) w.failures.push(`${info.method} ${info.url}: ${p.errorText}`);
    if (!inScope(info.url, this.cfg.scope)) return;
    if (SITE_UNREACHABLE.test(p.errorText)) {
      this.noteUnreachable(p.errorText, info.url);
      return;
    }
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
      this.say(`The tab left the scope (${url}). Pulling it back to ${back}.`);
      if (back) await this.send("Page.navigate", { url: back });
    } catch {
      /* ignore */
    } finally {
      this.pullingBack = false;
    }
  }

  // ---------- capture, settle, findings ----------

  async capture<T>(fn: () => Promise<T>): Promise<{ result: T; w: CaptureWindow }> {
    const w: CaptureWindow = { exceptions: [], ownExceptions: [], statuses: [], requests: 0, failures: [], dialogs: [], navigated: false, popups: [], blocked: [], urls: [], writes: [] };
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

  addFinding(f: { mode?: Mode; severity: Severity; kind: string; title: string; detail: string; url?: string; steps?: string[]; expectation?: string; screenshot?: boolean; evidence?: boolean; focus?: string | string[]; label?: string }): void {
    if (this.state === "done") return;
    const steps = f.steps ?? [...this.trailPrefix, ...this.trail, ...(f.expectation ? [f.expectation] : [])];
    // The knowledge base adds category, explanation, impact, remediation and references (engine/knowledge.ts).
    const finding: Finding = enrichFinding<Finding>({
      id: "f" + (this.store.list.length + 1) + "-" + Math.random().toString(36).slice(2, 6),
      mode: f.mode ?? this.currentMode ?? "explore",
      severity: f.severity,
      kind: f.kind,
      // Values of token/password-like URL parameters never reach a report.
      title: redactText(f.title.slice(0, 200)),
      detail: redactText(f.detail.slice(0, 1500)),
      url: redactText(f.url ?? this.currentUrl),
      at: new Date().toISOString(),
      steps: (steps.length ? steps : [`Open ${f.url ?? this.currentUrl}`]).map(redactText),
    });
    const res = this.store.add(finding);
    if (!res.added) return;
    this.say(`[${finding.severity}] ${finding.title}`);
    this.spider(`toast(${JSON.stringify(finding.severity)}, ${JSON.stringify(finding.title.slice(0, 140))})`);
    this.update(true);
    // `evidence` captures a screenshot of the exploited/affected page even for info findings (security proof shots).
    // Evidence shots get a higher ceiling and are not starved by earlier modes' screenshots: the security mode runs
    // last, so every exploitation finding still gets its proof shot even once ordinary findings have filled the cap.
    const cap = f.evidence ? MAX_EVIDENCE_SHOTS : MAX_SCREENSHOTS;
    if ((f.evidence || (f.screenshot !== false && finding.severity !== "info")) && this.screenshots < cap && !this.stopped) {
      this.screenshots++;
      // What to box in red. Without a target of its own, a finding raised right after GQAT used a control on
      // this page (an error on clicking, a form that crashed) is about that control.
      const recent = this.lastTarget && this.lastTarget.url === this.currentUrl && Date.now() - this.lastTarget.at < 8000 ? this.lastTarget.id : undefined;
      const focus = f.focus ? [f.focus].flat() : recent ? [`[data-netras-id="${recent}"]`] : [];
      const label = (f.label ?? focusLabel(finding.kind, finding.title)).slice(0, 90);
      const take = async () => {
        if (this.stopped) return;
        try {
          const s = await withTimeout(this.screenshot(800, focus, label), 8000, "screenshot");
          if (s) {
            finding.screenshot = s;
            this.update();
          }
        } catch (e) {
          if (!this.stopped) this.say(`Screenshot for "${finding.title.slice(0, 60)}" skipped: ${(e as Error).message}`);
        }
      };
      // Evidence shots (security proofs) are chained so an end-of-mode burst doesn't fire dozens of captureScreenshot
      // calls at once (which saturates the debugger and loses the later ones). Ordinary shots run independently.
      let shot: Promise<unknown>;
      if (f.evidence) {
        shot = this.evidenceChain.catch(() => {}).then(take);
        this.evidenceChain = shot;
      } else if (focus.length) {
        shot = this.focusChain.catch(() => {}).then(take);
        this.focusChain = shot;
      } else {
        shot = take();
      }
      shot = shot.finally(() => this.pendingShots.delete(shot));
      this.pendingShots.add(shot);
      this.pendingShot = shot;
    }
  }

  /**
   * A boxed screenshot measures where its element is, then captures: if GQAT moved on in between (opened the
   * next page, clicked, typed) the box would be drawn on a half-loaded page and land in the wrong place. So GQAT
   * finishes those shots (a second or so each) before it changes the page.
   */
  private async boxedShotsTaken(): Promise<void> {
    await withTimeout(this.focusChain, 9000, "screenshots").catch(() => {});
  }

  /** Waits (up to `ms`) for the screenshots already asked for, so the page can be changed without spoiling them. */
  async shotsTaken(ms = 10000): Promise<void> {
    if (this.pendingShots.size) await withTimeout(Promise.allSettled([...this.pendingShots]), ms, "screenshots").catch(() => {});
  }

  /**
   * A JPEG of what is on screen. With `focus` (where the problem is: CSS selectors, or "text:" plus words shown on the
   * page, tried in order) the first match is scrolled to the middle of the screen and every match in view gets a red
   * box, the first with `label` written on it in plain words, so anyone can see what is wrong and where. Afterwards
   * the boxes go and the page scrolls back to where it was.
   */
  async screenshot(maxWidth = 800, focus: string[] = [], label = ""): Promise<string | undefined> {
    const marked = focus.length ? await this.markForShot(focus, label) : false;
    try {
      return await this.captureView(maxWidth);
    } finally {
      if (marked) await this.cdp.send("Runtime.evaluate", { expression: UNMARK_FOR_SHOT }).catch(() => {});
    }
  }

  private async markForShot(focus: string[], label: string): Promise<boolean> {
    const r = await this.send<any>("Runtime.evaluate", { expression: `(${MARK_FOR_SHOT})(${JSON.stringify(focus)}, ${JSON.stringify(label)})`, awaitPromise: true, returnByValue: true }).catch(() => null);
    return r?.result?.value === true;
  }

  private async captureView(maxWidth: number): Promise<string | undefined> {
    const m = await this.send<any>("Page.getLayoutMetrics");
    const vv = m.cssVisualViewport ?? m.visualViewport;
    const width = Math.max(1, Math.round(vv.clientWidth));
    const height = Math.max(1, Math.round(Math.min(vv.clientHeight, 1400)));
    const scale = Math.min(1, maxWidth / width);
    // Evidence shows the page as visitors see it: GQAT steps out of the picture.
    if (this.spiderOn) await this.cdp.send("Runtime.evaluate", { expression: "window.__netrasSpider && window.__netrasSpider.hide(true)" }).catch(() => {});
    try {
      const r = await this.send<{ data: string }>("Page.captureScreenshot", { format: "jpeg", quality: 55, clip: { x: vv.pageX, y: vv.pageY, width, height, scale } });
      return r?.data ? "data:image/jpeg;base64," + r.data : undefined;
    } finally {
      if (this.spiderOn) this.spider("hide(false)");
    }
  }

  /** GQAT on the page (cfg.showSpider): fire-and-forget, never counted as an action, never waited for. */
  private spider(call: string): void {
    if (!this.spiderOn || this.stopped) return;
    void this.cdp.send("Runtime.evaluate", { expression: `window.__netrasSpider && window.__netrasSpider.${call}` }).catch(() => {});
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
    if (hashParamNames(url).length && this.hashRoutes.size < 200) this.hashRoutes.add(url);
    const c = canonicalUrl(url);
    if (this.seenUrls.has(c)) return;
    this.seenUrls.add(c);
    // Links are controls too: never follow one that signs out, deletes, pays… at this safety level.
    if (this.riskyUrl(url, from?.text ?? "")) return;
    // Crawling a sign-out link would end the test account's session for the rest of the run, at every level.
    if (riskCategories({ tag: "a", text: from?.text ?? "", href: url }).includes("signout")) {
      this.skippedRisky.add(`link "${from?.text || shortUrl(url)}" to ${shortUrl(url)} (signout, kept signed in)`);
      return;
    }
    this.queue.push({ url, key: c, from });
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
    // A new document has a new spider: give its dashboard the figures at once.
    this.lastHud = 0;
    this.update();
    if (!inScope(url, this.cfg.scope)) return;
    if (hashParamNames(this.currentUrl).length && this.hashRoutes.size < 200 && !/data-nsp|nsp[0-9a-z]{6}/i.test(this.currentUrl)) this.hashRoutes.add(this.currentUrl);
    // A URL GQAT built with test input (a probe payload, a monkey value) is not a page of the site: it is
    // still remembered as seen, so it is never queued or re-probed, but it must not count towards the pages
    // covered. Without this a security run reports one "page" per payload it tried.
    const crafted = this.isCrafted(this.currentUrl);
    const isNew = !crafted && !this.pages.has(url);
    if (!crafted) {
      this.pages.add(url);
      if (this.currentMode) this.modeActivity[this.currentMode]?.pages.add(url);
    }
    this.seenUrls.add(url);
    // Load time is measured once per path, on pages the site links to (not on URLs GQAT built with test input).
    const timingKey = new URL(url).origin + new URL(url).pathname;
    if (!this.timedPages.has(timingKey) && !crafted) {
      this.timedPages.add(timingKey);
      try {
        // Only a finished load of this very document counts. In a single-page app the navigation entry belongs to the
        // first page the tab loaded, and "now" would measure how long GQAT has been in the app.
        // Request count and weight come from Resource Timing; a cross-origin response without Timing-Allow-Origin
        // reports transferSize 0, so `sized` says how much of the weight could actually be seen.
        const t = await this.evaluate<Omit<PageTiming, "url"> | null>(
          `(() => { const n = performance.getEntriesByType('navigation')[0]; if (!n || !n.loadEventEnd) return null; const a = new URL(n.name), b = new URL(location.href); if (a.origin + a.pathname !== b.origin + b.pathname) return null; const rs = performance.getEntriesByType('resource'); let bytes = n.transferSize || 0, sized = n.transferSize ? 1 : 0; for (const r of rs) { if (r.transferSize) { bytes += r.transferSize; sized++; } } return { load: Math.round(n.loadEventEnd - n.startTime), ttfb: Math.round(n.responseStart - n.requestStart), requests: rs.length + 1, bytes, sized }; })()`,
        );
        if (t) this.pageTimings.push({ url, ...t });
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
    if (this.brain.name !== "local") shot = (await this.screenshot(1280).catch(() => undefined))?.replace(/^data:image\/jpeg;base64,/, "");
    const r = await this.brain.judge({ runId: this.runId, page: this.safeDigest(info.digest), screenshot: shot });
    for (const i of r.issues.slice(0, 5)) {
      this.addFinding({ mode: this.currentMode, severity: i.severity, kind: "judge", title: `${i.title} (${shortUrl(url)})`, detail: i.detail, url, expectation: `Observe: ${i.detail}`, ...(i.where ? { focus: `text:${i.where}`, label: i.title } : {}) });
    }
  }

  async decide(info: PageInfo, goal: string, deadline: number): Promise<{ action: Action; reason: string }> {
    const r = await this.brain.decide({ runId: this.runId, mode: this.currentMode ?? "explore", goal, page: this.safeDigest(info.digest), history: this.history.slice(-20), budget: { secondsLeft: Math.round(this.secondsLeft(deadline)) }, safety: this.cfg.safety, scope: this.cfg.scope });
    return r;
  }

  noteAction(action: Action, outcome: string, label?: string): void {
    this.actions++;
    const target = "target" in action ? action.target : "formId" in action ? action.formId : undefined;
    if (target) this.lastTarget = { id: target, url: this.currentUrl, at: Date.now() };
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
    await this.boxedShotsTaken();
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
      if (SITE_UNREACHABLE.test(r.errorText) && inScope(url, this.cfg.scope)) {
        // The whole site is unreachable: wait for it instead of failing page after page; carry on when it is back.
        this.noteUnreachable(r.errorText, url);
        if (await this.waitForSite(url)) return this.navigate(url, steps);
        return false;
      }
      if (!/ERR_BLOCKED_BY_CLIENT|ERR_ABORTED/.test(r.errorText) && !this.offline(r.errorText) && inScope(url, this.cfg.scope)) {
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
    await this.settle(2500);
    // After a redirect the page is somewhere else: record where the browser really is.
    const real = await this.evaluate<string>("location.href", 3000).catch(() => "");
    this.currentUrl = /^https?:/.test(real) ? real : url;
    if (await this.reauth(url)) return this.navigate(url, steps);
    await this.arrive();
    return true;
  }

  /** The reproduction steps that sign in first, while the run is signed in. */
  signInSteps(): string[] {
    const acct = this.signedInAs ? this.cfg.accounts.find((a) => a.role === this.signedInAs) : undefined;
    return acct ? [`Sign in as the "${acct.role}" test account (${acct.username})`] : [];
  }

  /**
   * The session ended (expired, or something GQAT pressed signed it out): opening `url` landed on the login
   * page. Signs in again, at most three times per run, and returns true so the caller opens `url` once more.
   */
  private async reauth(url: string): Promise<boolean> {
    if (!this.signedInAs || !this.loginPath || this.signingIn || this.relogins >= 3) return false;
    if (new URL(this.currentUrl).pathname !== this.loginPath || new URL(url).pathname === this.loginPath) return false;
    const pw = await this.evaluate<boolean>("!!Array.from(document.querySelectorAll('input[type=password]')).find((e) => e.getBoundingClientRect().width > 0)", 3000).catch(() => false);
    if (!pw) return false;
    const acct = this.cfg.accounts.find((a) => a.role === this.signedInAs);
    if (!acct) return false;
    this.relogins++;
    this.say(`Opening ${shortUrl(url)} showed the login page: the session ended. Signing in again as "${acct.role}".`);
    this.signedInAs = null;
    this.signingIn = true;
    try {
      return await login(this, acct);
    } finally {
      this.signingIn = false;
    }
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
  private async locate(id: string): Promise<{ x: number; y: number; rect?: { x: number; y: number; w: number; h: number } } | { error: string }> {
    const r = await this.evaluate<{ x: number; y: number; covered: string; rect: { x: number; y: number; w: number; h: number } } | null>(`(() => {
      const el = document.querySelector('[data-netras-id="${id}"]');
      if (!el) return null;
      el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
      const r = el.getBoundingClientRect();
      if (r.width < 1 || r.height < 1) return null;
      const x = Math.min(Math.max(r.left + r.width / 2, 1), innerWidth - 1), y = Math.min(Math.max(r.top + r.height / 2, 1), innerHeight - 1);
      const top = document.elementFromPoint(x, y);
      const ok = !top || top === el || el.contains(top) || top.contains(el) || (el.labels && Array.from(el.labels).some(l => l.contains(top)));
      return { x, y, rect: { x: r.left, y: r.top, w: r.width, h: r.height }, covered: ok ? '' : (top.tagName.toLowerCase() + (top.id ? '#' + top.id : '') + ' "' + (top.textContent || '').trim().slice(0, 40) + '"') };
    })()`);
    if (!r) return { error: "not found or not visible" };
    if (r.covered) return { error: `covered by ${r.covered}` };
    return { x: r.x, y: r.y, rect: r.rect };
  }

  async mouseClick(x: number, y: number, clickCount = 1, rect?: { x: number; y: number; w: number; h: number }): Promise<void> {
    this.spider(`point(${Math.round(x)}, ${Math.round(y)}${rect ? `, ${JSON.stringify(rect)}` : ""})`);
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
    for (let i = 1; i <= clickCount; i++) {
      await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: i });
      await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", buttons: 0, clickCount: i });
    }
    this.spider(`tap(${Math.round(x)}, ${Math.round(y)})`);
  }

  /** Clicks a control with real mouse events. Refuses risky controls. Returns false if it could not be clicked. */
  async click(c: RawControl, risky: boolean, opts: { double?: boolean } = {}): Promise<boolean> {
    this.check();
    await this.boxedShotsTaken();
    if (risky) {
      this.skippedRisky.add(`${describeControl(c)} on ${shortUrl(this.currentUrl)}`);
      return false;
    }
    const pos = await this.locate(c.id);
    if ("error" in pos) return false;
    this.step(`${opts.double ? "Double-click" : "Click"} the ${describeControl(c)}`);
    // Set before pressing: an error the press causes is reported while the press is still under way.
    this.lastTarget = { id: c.id, url: this.currentUrl, at: Date.now() };
    await this.mouseClick(pos.x, pos.y, opts.double ? 2 : 1, pos.rect);
    this.noteAction({ kind: "click", target: c.id }, "ok", c.text || c.ariaLabel);
    return true;
  }

  /**
   * Clears a field and types text into it with Input.insertText (date-like inputs get their value set directly).
   * A disabled or read-only field is left alone (returns false; not a failure). Keystrokes only go out when the field
   * really has focus: otherwise they would land in whichever field had it before and corrupt the form. The value is
   * read back afterwards; a field that does not hold what was typed counts in `typeFailures`.
   */
  async type(c: { id: string; type: string; label: string; tag?: string }, text: string, stepText?: string): Promise<boolean> {
    this.check();
    await this.boxedShotsTaken();
    if (c.type === "password" && !this.allowWrites) return false;
    const mode = await this.evaluate<string | null>(`(() => {
      const el = document.querySelector('[data-netras-id="${c.id}"]');
      if (!el) return 'gone';
      if (el.matches(':disabled') || el.readOnly || el.closest('[inert], [aria-disabled="true"]')) return 'locked';
      el.scrollIntoView({ block: 'center', behavior: 'instant' });
      el.focus();
      const direct = /^(date|datetime-local|month|week|time|color|range|select-one|select-multiple)$/.test(el.type || '');
      if (!direct && document.activeElement !== el && !(el.isContentEditable && el.contains(document.activeElement))) return 'unfocused';
      if ('value' in el) {
        const proto = Object.getPrototypeOf(el);
        const set = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
        if (set) set.call(el, ''); else el.value = '';
        el.dispatchEvent(new Event('input', { bubbles: true }));
      } else if (el.isContentEditable) el.textContent = '';
      return direct ? 'direct' : 'type';
    })()`).catch(() => "gone");
    if (mode === "locked") return false;
    if (mode !== "direct" && mode !== "type") {
      this.typeFailures++;
      return false;
    }
    const shown = text.length > 60 ? `a ${text.length}-character text ("${text.slice(0, 30)}…")` : `"${text}"`;
    this.step(stepText ?? `Type ${shown} into the ${fieldName(c)}`);
    const setValue = `(() => { const el = document.querySelector('[data-netras-id="${c.id}"]'); if (!el) return; const set = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value')?.set; set ? set.call(el, ${JSON.stringify(text)}) : (el.value = ${JSON.stringify(text)}); el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); })()`;
    if (mode === "direct") await this.evaluate(setValue);
    else if (text) await this.send("Input.insertText", { text });
    // Read the value back: a field that formats, limits or resets its input may not hold what was typed. A shorter value
    // is fine when the field has a maxlength (that is the field doing its job).
    const held = `(() => { const el = document.querySelector('[data-netras-id="${c.id}"]'); if (!el) return null; const v = 'value' in el ? String(el.value) : el.textContent || ''; return { v, max: el.maxLength > 0 ? el.maxLength : -1 }; })()`;
    const digits = (x: string) => x.replace(/\D/g, "");
    // Masked phone/number fields reformat what is typed; their digits must still match.
    const fits = (r: { v: string; max: number }) => r.v === text || (r.max > 0 && r.v === text.slice(0, r.max)) || (/^(tel|number)$/.test(c.type) && digits(r.v) === digits(text));
    let got = await this.evaluate<{ v: string; max: number } | null>(held).catch(() => null);
    if (got && !fits(got) && mode === "type") {
      // Controlled inputs sometimes drop the keystrokes on their first render: set the value the way frameworks see it.
      await this.evaluate(setValue).catch(() => {});
      got = await this.evaluate<{ v: string; max: number } | null>(held).catch(() => null);
    }
    if (got && !fits(got)) this.typeFailures++;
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

  // ---------- checks, buttons ----------

  /** Marks one of the 16 checks as executed, optionally with a note for the report. */
  markCheck(id: CheckId, note?: string): void {
    this.checksRun.add(id);
    if (note) this.noteCheck(id, note);
  }

  /** The check ran only in part (out of time, or limited by the safety level); `note` says what was left out. */
  partialCheck(id: CheckId, note: string): void {
    this.checksRun.add(id);
    this.checksPartial.add(id);
    this.noteCheck(id, note);
  }

  noteCheck(id: CheckId, note: string): void {
    const cur = this.checkNotes[id];
    if (cur?.includes(note)) return;
    this.checkNotes[id] = cur ? `${cur} ${note}` : note;
  }

  /** Records what happened to a button (one entry per page + label; a press replaces "skipped"). */
  recordButton(page: string, label: string, result: ButtonResult["result"]): void {
    const key = `${canonicalUrl(page)}|${label}`;
    const cur = this.buttons.get(key);
    if (cur && cur.result !== "skipped-risky" && result === "skipped-risky") return;
    if (!cur && this.buttons.size >= 2000) return;
    this.buttons.set(key, { page: canonicalUrl(page), label, result });
  }

  hasButton(page: string, label: string): boolean {
    return this.buttons.has(`${canonicalUrl(page)}|${label}`);
  }

  /** True when a finding of this kind already exists for this page (any title), e.g. from the ui mode. */
  hasFindingOf(kind: string, url: string): boolean {
    const path = (u: string) => {
      try {
        const x = new URL(u);
        return x.origin + x.pathname;
      } catch {
        return u;
      }
    };
    return this.store.list.some((f) => f.kind === kind && path(f.url) === path(url));
  }

  // ---------- probes (audit and security) ----------

  /** Waits so that probe requests never exceed 4 per second. */
  async pace(): Promise<void> {
    const wait = this.pacer.reserve();
    if (wait > 0) await this.sleep(wait);
  }

  /** Makes sure the tab shows an in-scope page of the URL's origin, so in-page fetches are same-origin. */
  async ensureOrigin(url: string): Promise<boolean> {
    if (sameOrigin(this.currentUrl, url) && inScope(this.currentUrl, this.cfg.scope) && this.canFetchFrom(this.currentUrl)) return true;
    const known = [...this.pages].find((p) => sameOrigin(p, url) && (this.docs.get(p)?.status ?? 200) < 400 && this.canFetchFrom(p));
    const target = known ?? new URL(url).origin + "/";
    if (!inScope(target, this.cfg.scope)) return false;
    return (await this.navigate(target)) && sameOrigin(this.currentUrl, url);
  }

  /** Records a URL GQAT built itself, so a 4xx from it is not reported as a broken link. */
  markCrafted(url: string): void {
    this.crafted.add(canonicalUrl(url));
  }

  /** A URL GQAT built with test input (a probe marker or payload), not a page of the site. */
  isCrafted(url: string): boolean {
    if (this.crafted.has(canonicalUrl(url))) return true;
    try {
      return CRAFTED_MARK.test(decodeURIComponent(url));
    } catch {
      return CRAFTED_MARK.test(url);
    }
  }

  /** Whether in-page requests can run from this document: an HTML page whose security policy allows connecting.
   * Downloads, JSON responses and sandboxed documents (CSP default-src 'none' or sandbox) block fetch, so probes
   * from them would fail and the browser would log the refusals as console errors. */
  private canFetchFrom(page: string): boolean {
    const doc = this.docs.get(canonicalUrl(page));
    if (!doc) return true;
    if (doc.mimeType && !/html/i.test(doc.mimeType)) return false;
    const csp = doc.headers["content-security-policy"] ?? "";
    if (/(^|;)\s*sandbox\b/i.test(csp)) return false;
    return !(/default-src\s+'none'/i.test(csp) && !/connect-src/i.test(csp));
  }

  /**
   * One GET/HEAD request from inside the tested page (same origin, no cookies unless asked, at most 4/s). Marked as a
   * replay so it never creates findings by itself; the caller judges the result. Bodies stay in the page unless
   * `keepBody` asks for some (sensitive files are judged in the page by `signature`).
   */
  async probe(url: string, o: ProbeOptions = {}): Promise<ProbeResult> {
    const fail = (error: string): ProbeResult => ({ status: 0, type: "error", headers: {}, size: 0, body: "", sig: false, marker: false, finalUrl: "", redirected: false, error });
    if (!inScope(url, this.cfg.scope)) return fail("out of scope");
    if (this.riskyUrl(url)) return fail("risky URL");
    if (!(await this.ensureOrigin(url))) return fail("could not open a page of that origin");
    if (!o.asPage) this.crafted.add(canonicalUrl(url));
    await this.pace();
    const id = "p" + Math.random().toString(36).slice(2, 10);
    if (o.origin || o.overrideMethod) this.probeOverrides.set(id, { origin: o.origin, method: o.overrideMethod });
    const args = {
      url,
      id,
      method: o.method ?? "GET",
      credentials: o.credentials ?? "omit",
      redirect: o.redirect ?? "follow",
      keep: o.keepBody ?? 0,
      sig: o.signature ?? "",
      marker: o.marker ?? "",
      timeout: o.timeoutMs ?? 10000,
    };
    try {
      this.actions++;
      return (await this.evaluate<ProbeResult>(`(${IN_PAGE_PROBE.toString()})(${JSON.stringify(args)})`, args.timeout + 4000)) ?? fail("no answer");
    } catch (e) {
      return fail((e as Error).message);
    } finally {
      this.probeOverrides.delete(id);
    }
  }

  /**
   * The HTTP status of an out-of-scope URL, without cookies, never followed in the tab: a no-cors fetch from the page
   * whose real status is read from the Network domain. HEAD first, then GET when HEAD is refused or fails.
   */
  async probeExternal(url: string): Promise<{ status: number; error?: string; method: string }> {
    let last: { status: number; error?: string; method: string } = { status: 0, error: "not checked", method: "HEAD" };
    const key = new URL(url).toString();
    for (const method of ["HEAD", "GET"] as const) {
      await this.pace();
      const w: Watch = { done: false };
      this.watch.set(key, w);
      try {
        this.actions++;
        const js = `(async () => { const c = new AbortController(); const t = setTimeout(() => c.abort(), 8000); try { await fetch(${JSON.stringify(key)}, { method: ${JSON.stringify(method)}, mode: "no-cors", credentials: "omit", cache: "no-store", redirect: "follow", referrerPolicy: "no-referrer", signal: c.signal }); return ""; } catch (e) { return String(e && e.message || e); } finally { clearTimeout(t); } })()`;
        const err = await this.evaluate<string>(js, 12000).catch((e) => (e as Error).message);
        for (let i = 0; i < 20 && !w.done; i++) await this.sleep(100);
        last = w.done ? { status: w.status ?? 0, error: w.error, method } : { status: 0, error: err || "no response seen", method };
      } finally {
        this.watch.delete(key);
      }
      if (last.status && last.status < 400) return last;
    }
    return last;
  }

  /** Cookies the browser would send to these URLs (CDP Network.getCookies). */
  async cookiesFor(urls: string[]): Promise<CdpCookie[]> {
    const r = await this.send<{ cookies: CdpCookie[] }>("Network.getCookies", { urls: [...new Set(urls)].slice(0, 100) }).catch(() => ({ cookies: [] as CdpCookie[] }));
    return r.cookies ?? [];
  }
}

export type CdpCookie = { name: string; value: string; domain: string; path: string; expires: number; httpOnly: boolean; secure: boolean; session: boolean; sameSite?: string; priority?: string; sourceScheme?: string; partitionKey?: unknown };

/** Runs inside the tested page: one fetch, reduced to facts. Self-contained (stringified). */
function IN_PAGE_PROBE(a: { url: string; id: string; method: string; credentials: RequestCredentials; redirect: RequestRedirect; keep: number; sig: string; marker: string; timeout: number }): Promise<ProbeResult> {
  return (async () => {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), a.timeout);
    try {
      const r = await fetch(a.url, { method: a.method, credentials: a.credentials, redirect: a.redirect, cache: "no-store", headers: { "X-Netras-Replay": a.id }, signal: ctl.signal });
      const headers: Record<string, string> = {};
      r.headers.forEach((v, k) => {
        headers[k] = v;
      });
      let size = 0;
      let body = "";
      let sig = false;
      let marker = false;
      if (a.method !== "HEAD" && r.type !== "opaqueredirect") {
        const buf = await r.arrayBuffer();
        size = buf.byteLength;
        const text = new TextDecoder("utf-8").decode(buf.slice(0, 300000));
        if (a.sig) sig = new RegExp(a.sig).test(text.slice(0, 4096));
        const ct = headers["content-type"] || "";
        if (a.marker && (!ct || /html/i.test(ct))) marker = !!new DOMParser().parseFromString(text, "text/html").querySelector('[data-nsp="' + a.marker + '"]');
        body = text.slice(0, a.keep);
      }
      return { status: r.status, type: r.type, headers, size, body, sig, marker, finalUrl: r.url, redirected: r.redirected };
    } catch (e) {
      return { status: 0, type: "error", headers: {}, size: 0, body: "", sig: false, marker: false, finalUrl: "", redirected: false, error: String((e as Error)?.message || e) };
    } finally {
      clearTimeout(timer);
    }
  })();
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

/**
 * Where a form field is, for its finding's red box, best first. GQAT's own id goes when the page re-renders or
 * reloads after a submit, so the field's name, placeholder and label text (stable across reloads) back it up.
 */
export function fieldTargets(f: { id: string; name?: string; placeholder?: string; label?: string }): string[] {
  const q = (v: string) => JSON.stringify(v);
  const field = ":is(input, textarea, select)";
  // GQAT's ids are handed out afresh each time it reads the page, so after a re-render an old id can name a
  // different element: the field's own attributes come first, and an id only counts while it is still on a field.
  return [
    ...(f.name ? [`${field}[name=${q(f.name)}]`] : []),
    ...(f.placeholder ? [`${field}[placeholder=${q(f.placeholder)}]`] : []),
    ...(f.label && f.label.length >= 3 ? [`${field}[aria-label=${q(f.label)}]`] : []),
    `${field}[data-netras-id="${f.id}"]`,
    ...(f.label && f.label.length >= 3 ? [`text:${f.label}`] : []),
  ];
}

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

/**
 * Runs in the page. `focus` lists where the problem is, best first: CSS selectors, or "text:" and words shown on the
 * page (the smallest visible element containing them). The first entry that matches something visible wins: its
 * first match is scrolled to the middle of the screen, and every match in view (up to eight) gets a red box drawn
 * over the page (an overlay: the page's own styles are untouched). The first box carries `label`, a short caption in
 * plain words. Remembers the scroll position for UNMARK_FOR_SHOT and resolves after two frames, so lazy images near
 * the element can paint. False when nothing could be found.
 */
const MARK_FOR_SHOT = `(focus, label) => {
  const shown = (e) => {
    const r = e.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const cs = getComputedStyle(e);
    return cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity) > 0.05;
  };
  const byText = (words) => {
    const norm = (t) => (t || '').replace(/\\s+/g, ' ').trim().toLowerCase();
    const want = norm(words);
    if (want.length < 3) return [];
    let best = null, size = Infinity;
    for (const e of document.body.querySelectorAll('*')) {
      if (/^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE|svg)$/i.test(e.tagName)) continue;
      const t = e.textContent || '';
      if (t.length >= size || t.length < want.length || !norm(t).includes(want)) continue;
      if (!shown(e) || !norm(e.innerText).includes(want)) continue;
      best = e; size = t.length;
    }
    if (!best) return [];
    // The box hugs the words themselves when they sit in one piece of text, not the whole (maybe page-wide) block.
    const raw = words.trim().toLowerCase();
    const walk = document.createTreeWalker(best, NodeFilter.SHOW_TEXT);
    for (let n = walk.nextNode(); n; n = walk.nextNode()) {
      const i = (n.textContent || '').toLowerCase().indexOf(raw);
      if (i < 0) continue;
      const range = document.createRange();
      range.setStart(n, i);
      range.setEnd(n, i + raw.length);
      return [{ scroll: best, box: range }];
    }
    return [{ scroll: best, box: best }];
  };
  let els = [];
  for (const f of focus) {
    try {
      els = f.startsWith('text:') ? byText(f.slice(5)) : Array.from(document.querySelectorAll(f)).filter(shown).map((e) => ({ scroll: e, box: e }));
    } catch (e) { els = []; }
    if (els.length) break;
  }
  if (!els.length) return false;
  window.__netrasShotScroll = [scrollX, scrollY];
  els[0].scroll.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
  const layer = document.createElement('div');
  layer.id = '__netras_shot_mark';
  layer.setAttribute('aria-hidden', 'true');
  layer.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
  const pad = 4, W = innerWidth, H = innerHeight;
  let first = null;
  for (const e of els.slice(0, 8)) {
    const r = e.box.getBoundingClientRect();
    if (r.bottom < 0 || r.top > H || r.right < 0 || r.left > W) continue;
    const l = Math.max(2, r.left - pad), t = Math.max(2, r.top - pad);
    const w = Math.max(10, Math.min(r.right + pad, W - 2) - l), h = Math.max(10, Math.min(r.bottom + pad, H - 2) - t);
    const box = document.createElement('div');
    box.style.cssText = 'position:absolute;box-sizing:border-box;border:3px solid #e11d48;border-radius:4px;box-shadow:0 0 0 2px #fff,0 0 0 6px rgba(225,29,72,.3);'
      + 'left:' + l + 'px;top:' + t + 'px;width:' + w + 'px;height:' + h + 'px;';
    layer.appendChild(box);
    first = first || { l, t, w, h };
  }
  if (!first) return false;
  if (label) {
    const tag = document.createElement('div');
    tag.textContent = label;
    tag.style.cssText = 'position:absolute;max-width:' + Math.min(420, W - 16) + 'px;background:#e11d48;color:#fff;font:600 13px/1.35 system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;'
      + 'padding:4px 9px;border-radius:4px;box-shadow:0 2px 6px rgba(0,0,0,.35);white-space:normal;letter-spacing:0;text-align:left;';
    layer.appendChild(tag);
    document.documentElement.appendChild(layer);
    const th = tag.offsetHeight, tw = tag.offsetWidth;
    const above = first.t - th - 6;
    const top = above >= 2 ? above : first.t + first.h + 6 + th <= H ? first.t + first.h + 6 : Math.max(2, first.t + 4);
    tag.style.top = top + 'px';
    tag.style.left = Math.max(8, Math.min(first.l, W - tw - 8)) + 'px';
  } else document.documentElement.appendChild(layer);
  return new Promise((res) => requestAnimationFrame(() => requestAnimationFrame(() => res(true))));
}`;

const UNMARK_FOR_SHOT = `(() => {
  const b = document.getElementById('__netras_shot_mark'); if (b) b.remove();
  const p = window.__netrasShotScroll; if (p) { window.scrollTo({ left: p[0], top: p[1], behavior: 'instant' }); delete window.__netrasShotScroll; }
})()`;

/** The caption on a finding's red box: what is wrong, in words anyone understands. Kinds not listed use the title. */
const FOCUS_LABELS: Record<string, string> = {
  "horizontal-overflow": "This sticks out past the edge of the screen",
  "clipped-text": "The text here is cut off",
  "small-tap-target": "Too small to tap with a finger",
  overlap: "These controls sit on top of each other",
  "img-no-alt": "This image has no description for blind users",
  "unlabelled-field": "This field has no label saying what to enter",
  "unnamed-control": "This button has no name screen readers can read",
  "low-contrast": "This text is too faint to read easily",
  "dead-control": "Pressing this does nothing",
  "button-error": "Pressing this causes an error",
  "js-exception": "Using this caused a JavaScript error",
  "server-error": "Using this made the server fail",
  "form-crash": "Submitting with this input breaks the form",
  "form-rejects-valid": "This form refuses correct information",
  "form-accepts-invalid": "This field accepts wrong input without a warning",
  "input-reflected-unescaped": "Typed input runs as code here (security hole)",
  "input-server-error": "This input makes the server fail",
  "no-length-limit": "This field accepts unlimited text",
  "login-failed": "Signing in fails here",
};

function focusLabel(kind: string, title: string): string {
  return FOCUS_LABELS[kind] ?? title.replace(/\s*[(:]\s*https?:\/\/\S+\)?$/, "").replace(/: \/\S*$/, "");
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
