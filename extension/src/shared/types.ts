// Shared types: the contract between the side panel, the background worker, the engine and the GQAT server.
// The first block mirrors ARCHITECTURE.md exactly ("extension/src/shared/types.ts is the source of truth").

export type Mode = "explore" | "functional" | "ui" | "monkey" | "api" | "audit" | "security";
export type Severity = "critical" | "major" | "minor" | "info";
export type SafetyLevel = "safe" | "standard" | "full";

export type Control = {
  id: string;
  role: string;
  text: string;
  tag: string;
  href?: string;
  inputType?: string;
  risky: boolean;
  box: { x: number; y: number; w: number; h: number };
};

export type PageDigest = {
  url: string;
  title: string;
  text: string; // visible text, max 4000 chars
  controls: Control[]; // max 120
  forms: { id: string; fields: { id: string; label: string; type: string; required: boolean }[] }[];
  errors: string[];
};

export type Action =
  | { kind: "click"; target: string }
  | { kind: "type"; target: string; text: string }
  | { kind: "select"; target: string; value: string }
  | { kind: "navigate"; url: string }
  | { kind: "key"; key: string }
  | { kind: "back" }
  | { kind: "reload" }
  | { kind: "resize"; width: number; height: number }
  | { kind: "submit"; formId: string }
  | { kind: "done" };

export type Finding = {
  id: string;
  mode: Mode;
  severity: Severity;
  kind: string;
  title: string;
  detail: string;
  url: string;
  at: string;
  steps: string[]; // how to reproduce
  screenshot?: string; // data URL
  // Plain-language explanation, filled from the knowledge base (engine/knowledge.ts) by kind when the finding is made.
  category?: Category;
  explanation?: string; // what this means, written for anyone
  impact?: string; // what can go wrong if it is not fixed
  remediation?: string; // how to fix it
  references?: string[]; // OWASP / CWE / MDN / WCAG links
  /** A second opinion on a security finding from the AI brain, which judged the recorded evidence. Never changes the severity. */
  aiReview?: FindingReview;
};

/**
 * "confirmed": the recorded evidence proves the issue. "likely": it points to a real issue but does not prove it.
 * "doubtful": the evidence is weak or has a harmless explanation, so check it by hand before acting on it.
 */
export type ReviewVerdict = "confirmed" | "likely" | "doubtful";
export type FindingReview = { verdict: ReviewVerdict; note: string; model?: string };

/** The 16 site checks, in report order. Each finding belongs to one check or to one of the extra categories. */
export type CheckId =
  | "https-headers"
  | "general-headers"
  | "favicon"
  | "page-titles"
  | "broken-links"
  | "buttons"
  | "robots"
  | "icons"
  | "logo"
  | "policies"
  | "cookie-banner"
  | "header-footer"
  | "responsive"
  | "browsers"
  | "input-validation"
  | "vapt";
export type Category =
  | CheckId
  | "stability"
  | "accessibility"
  | "layout"
  | "api"
  | "ai-review"
  // WSTG deep-security areas (all roll up under the "vapt" check in the 16-check summary):
  | "injection"
  | "client-side"
  | "session"
  | "authn"
  | "authz"
  | "logic"
  | "crypto"
  | "error-handling";

export const CHECKS: { id: CheckId; name: string }[] = [
  { id: "https-headers", name: "HTTPS and security headers" },
  { id: "general-headers", name: "General headers" },
  { id: "favicon", name: "Favicon" },
  { id: "page-titles", name: "Page titles" },
  { id: "broken-links", name: "Broken links" },
  { id: "buttons", name: "Buttons work" },
  { id: "robots", name: "robots.txt, sitemap and security.txt" },
  { id: "icons", name: "Icons" },
  { id: "logo", name: "Logo is clickable" },
  { id: "policies", name: "Policy pages" },
  { id: "cookie-banner", name: "Cookie banner and consent" },
  { id: "header-footer", name: "Header and footer alignment" },
  { id: "responsive", name: "Responsiveness" },
  { id: "browsers", name: "Browser compatibility (user-agent check)" },
  { id: "input-validation", name: "Input validation" },
  { id: "vapt", name: "Security" },
];

/** "partial": the check ran but did not finish (time ran out, or the safety level limited it), so it is not a pass. */
export type CheckResult = { id: CheckId; name: string; status: "passed" | "issues" | "partial" | "not-run"; findings: number; note?: string };

/** One button GQAT pressed (or chose not to), for the button coverage table. */
export type ButtonResult = { page: string; label: string; result: "worked" | "no-effect" | "error" | "skipped-risky" | "disabled" };

export type Account = { role: string; loginUrl: string; username: string; password: string };

export type RunConfig = {
  /** The user confirmed they own the target or are authorized to test it (sent to the server with the scan). */
  authorized?: boolean;
  scope: string[];
  modes: Mode[];
  minutes: number;
  safety: SafetyLevel;
  accounts: Account[];
  seed: number;
  /** Draw GQAT on the tested page (walks to what it presses, spins its web, pops up findings). Default on. */
  showSpider?: boolean;
  /** Who the report is prepared for (a company or team), shown on its Document Control table. Defaults to the site. */
  preparedFor?: string;
  /** Pause after recon so the tester can review the application map before testing starts (default on). */
  reviewMap?: boolean;
};

// ---- The application map (recon) ----

/** Where recon learned about a page or endpoint. */
export type SurfaceSource = "link" | "sitemap" | "robots" | "script" | "common-path" | "openapi" | "network" | "form";
/**
 * What one GET said: "live" (it answers), "needs-sign-in", "forbidden", "not-found" (including soft 404s), "error"
 * (5xx or no answer), "redirect" (somewhere else), "unchecked" (no time left) or "skipped" (a risky URL, never opened).
 */
export type SurfaceStatus = "live" | "needs-sign-in" | "forbidden" | "not-found" | "error" | "redirect" | "unchecked" | "skipped";
/** `linked`: some page links to it. A live page that nothing links to is hidden. `anonymous`: the same GET signed out. */
export type SurfacePage = { url: string; sources: SurfaceSource[]; status: SurfaceStatus; httpStatus?: number; linked: boolean; anonymous?: SurfaceStatus; title?: string };
export type SurfaceEndpoint = { method: string; url: string; sources: SurfaceSource[]; status?: SurfaceStatus; httpStatus?: number };
export type SurfaceForm = { page: string; action: string; method: "GET" | "POST"; fields: string[] };
export type SurfaceMap = {
  builtAt: string;
  seconds: number;
  /** Recon ran signed in with the first test account. */
  signedIn: boolean;
  pages: SurfacePage[];
  endpoints: SurfaceEndpoint[];
  /** Routes with parameters ("/users/:id"), listed but never requested. */
  templates: string[];
  forms: SurfaceForm[];
  tech: string[];
  notes: string[];
  counts: { pages: number; live: number; hidden: number; needsSignIn: number; forbidden: number; broken: number; notFound: number; endpoints: number; forms: number; scriptsRead: number };
};

export type RunStatus = {
  state: "idle" | "running" | "stopping" | "done";
  startedAt?: string;
  actions: number;
  pages: number;
  findings: Finding[];
  currentMode?: Mode;
  log: string[];
  /** Recon: mapping the application, waiting for the tester to review the map, or done. */
  recon?: "mapping" | "review" | "done";
  /** The application map, once recon has built it. */
  map?: SurfaceMap;
};

// ---- Brain API (GQAT server) ----

/** One past action as the service sees it, e.g. { action: "click n4 “Pricing”", url, outcome: "navigated" }. */
export type ActionSummary = { action: string; url?: string; outcome?: string; at?: string };

export type DecideRequest = {
  runId: string;
  mode: Mode;
  goal: string;
  page: PageDigest;
  history: ActionSummary[];
  budget: { secondsLeft: number };
  safety: SafetyLevel;
  scope: string[];
};
export type DecideResponse = { action: Action; reason: string };

export type JudgeRequest = { runId: string; page: PageDigest; screenshot?: string; expectation?: string };
/** `where`: a few words copied exactly from the page at the problem, so its screenshot can box them in red. */
export type JudgeIssue = { severity: Severity; title: string; detail: string; where?: string };
export type JudgeResponse = { issues: JudgeIssue[] };

export type RunStats = {
  actions: number;
  pages: number;
  endpoints: number;
  durationSeconds: number;
  bySeverity: Record<Severity, number>;
  byMode: Record<Mode, number>;
};
/** findings are sent without screenshots; stats is a flat map (max 100 entries). */
export type ReportRequest = { runId: string; findings: Omit<Finding, "screenshot">[]; stats: Record<string, number | string | boolean> };
export type ReportResponse = { summary: string };

// ---- Extension-internal additions (not part of the service contract) ----

/** What a stored run looks like (chrome.storage.local "report:<id>", and the JSON export). Passwords are never stored. */
export type ModeActivity = { actions: number; pages: number; seconds: number };

export type RunRecord = {
  id: string;
  tool: "GQAT";
  version: string;
  startedAt: string;
  endedAt: string;
  config: Omit<RunConfig, "accounts"> & { accounts: { role: string; loginUrl: string; username: string }[] };
  brain: "netras" | "local" | "claude";
  /** The Claude model, when the run used the tester's own Anthropic key. */
  brainModel?: string;
  summary: string;
  stats: RunStats;
  coverage: { pages: string[]; endpoints: string[]; externalLinks: string[]; skippedRisky: string[]; buttons?: ButtonResult[] };
  checks?: CheckResult[]; // the 16 checks and their outcome, in CHECKS order
  /** The application map recon built before testing (absent on older records). */
  map?: SurfaceMap;
  /** What each test mode did (absent on older records): actions taken, distinct pages visited and seconds spent. */
  modeActivity?: Partial<Record<Mode, ModeActivity>>;
  findings: Finding[];
  /** The run's log lines (what was tested, skipped or not finished); absent on older records. */
  log?: string[];
  stoppedBy: "user" | "time" | "tab-closed" | "detached" | "error" | "complete";
};

export type ReportIndexEntry = {
  id: string;
  startedAt: string;
  endedAt: string;
  scope: string[];
  modes: Mode[];
  counts: Record<Severity, number>;
  total: number;
};

export type Settings = {
  /** The GQAT server the sign-in screen offers by default. */
  serviceUrl: string;
  offline: boolean;
  /** The tester's own Anthropic API key. When set, the brain calls Claude directly from this browser. */
  anthropicKey: string;
  /** The Claude model used with that key. */
  anthropicModel: string;
};

// The GQAT server this build talks to: the production address in store builds (npm run release), the local
// development server otherwise.
export const BUILT_IN_SERVICE_URL = typeof __SERVICE_URL__ === "string" && __SERVICE_URL__ ? __SERVICE_URL__ : "http://127.0.0.1:8787";

export const DEFAULT_SETTINGS: Settings = { serviceUrl: BUILT_IN_SERVICE_URL, offline: false, anthropicKey: "", anthropicModel: "claude-opus-5-5" };

/**
 * Stored settings with defaults filled in. Older builds had a licence key field: it is dropped, and an Anthropic key
 * that had been pasted into it is moved to where it belongs.
 */
export function normalizeSettings(stored: unknown): Settings {
  const { licenceKey, ...rest } = (stored as (Partial<Settings> & { licenceKey?: string }) | undefined) ?? {};
  const s: Settings = { ...DEFAULT_SETTINGS, ...rest };
  const old = typeof licenceKey === "string" ? licenceKey.trim() : "";
  if (/^sk-ant-/.test(old) && !s.anthropicKey) s.anthropicKey = old;
  return s;
}

/** How a run names its brain, in the log and the report. */
export function brainLabel(brain: RunRecord["brain"], model?: string): string {
  if (brain === "claude") return `Claude${model ? ` (${model})` : ""}, with your Anthropic key`;
  return brain === "netras" ? "GQAT server" : "built-in rules (offline)";
}

export const ALL_MODES: Mode[] = ["explore", "functional", "ui", "monkey", "api", "audit", "security"];
export const SEVERITIES: Severity[] = ["critical", "major", "minor", "info"];

/**
 * Messages between the panel and the background worker (chrome.runtime).
 * `tabId` is an optional extension of the documented messages: the panel always sends it so a run is bound to the
 * tab the tester is looking at (one run per tab); without it the background uses the active tab.
 */
export type PanelMessage =
  | { type: "start"; config: RunConfig; tabId?: number }
  | { type: "stop"; tabId?: number }
  /** The tester reviewed the application map: start testing. */
  | { type: "continue"; tabId?: number }
  | { type: "status"; tabId?: number }
  | { type: "screenshot"; tabId?: number; findingId: string }
  | { type: "pdf"; tabId?: number; reportId: string }
  | { type: "runs"; tabId?: number }
  /** Firefox: the print page (print.html) has the report on screen and ready to save as PDF. */
  | { type: "print-ready"; tabId?: number; reportId: string; ok: boolean };

/** A scan running in this browser, in any tab (the answer to "runs"). `scanId` is its id on the GQAT server. */
export type ActiveRun = { tabId: number; title: string; url: string; state: RunStatus["state"]; scanId: string; startedAt: string };

/** `data`: the PDF itself (Chrome). `saved`: Firefox saved it through its own Save dialog; `false` if cancelled. */
export type PdfReply = { ok: true; data: string } | { ok: true; saved: boolean } | { ok: false; error: string };

export type BackgroundBroadcast = { type: "update"; status: RunStatus; tabId: number };

export type StartReply = { ok: true; runId: string } | { ok: false; error: string; code?: string };
