// Shared types: the contract between the side panel, the background worker, the engine and the Netras service.
// The first block mirrors ARCHITECTURE.md exactly ("extension/src/shared/types.ts is the source of truth").

export type Mode = "explore" | "functional" | "ui" | "monkey" | "api";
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
};

export type Account = { role: string; loginUrl: string; username: string; password: string };

export type RunConfig = {
  scope: string[];
  modes: Mode[];
  minutes: number;
  safety: SafetyLevel;
  accounts: Account[];
  seed: number;
};

export type RunStatus = {
  state: "idle" | "running" | "stopping" | "done";
  startedAt?: string;
  actions: number;
  pages: number;
  findings: Finding[];
  currentMode?: Mode;
  log: string[];
};

// ---- Brain API (Netras service) ----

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
export type JudgeIssue = { severity: Severity; title: string; detail: string };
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

export type MeResponse = {
  client: string;
  plan: string;
  month?: string;
  usage: { runsThisMonth: number; actionsThisMonth: number };
  limits: Record<string, unknown>;
};

// ---- Extension-internal additions (not part of the service contract) ----

/** What a stored run looks like (chrome.storage.local "report:<id>", and the JSON export). Passwords are never stored. */
export type RunRecord = {
  id: string;
  tool: "Netras Spider";
  version: string;
  startedAt: string;
  endedAt: string;
  config: Omit<RunConfig, "accounts"> & { accounts: { role: string; loginUrl: string; username: string }[] };
  brain: "netras" | "local";
  summary: string;
  stats: RunStats;
  coverage: { pages: string[]; endpoints: string[]; externalLinks: string[]; skippedRisky: string[] };
  findings: Finding[];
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
  serviceUrl: string;
  licenceKey: string;
  offline: boolean;
};

export const DEFAULT_SETTINGS: Settings = { serviceUrl: "https://api.netras.example", licenceKey: "", offline: false };

export const ALL_MODES: Mode[] = ["explore", "functional", "ui", "monkey", "api"];
export const SEVERITIES: Severity[] = ["critical", "major", "minor", "info"];

/**
 * Messages between the panel and the background worker (chrome.runtime).
 * `tabId` is an optional extension of the documented messages: the panel always sends it so a run is bound to the
 * tab the tester is looking at (one run per tab); without it the background uses the active tab.
 */
export type PanelMessage =
  | { type: "start"; config: RunConfig; tabId?: number }
  | { type: "stop"; tabId?: number }
  | { type: "status"; tabId?: number }
  | { type: "screenshot"; tabId?: number; findingId: string };

export type BackgroundBroadcast = { type: "update"; status: RunStatus; tabId: number };

export type StartReply = { ok: true; runId: string } | { ok: false; error: string };
