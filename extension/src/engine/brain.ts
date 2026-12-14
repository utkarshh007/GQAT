// The brain: decides the next action, judges whether a page looks broken and writes the executive summary.
// RemoteBrain calls the Netras service (licence key); ClaudeBrain (claude.ts) calls Claude directly with the
// tester's own Anthropic key; LocalBrain is the built-in rule brain used offline and as the fallback whenever either
// is unreachable or refuses.
import type { Action, ActionSummary, DecideRequest, DecideResponse, Finding, FindingReview, JudgeRequest, JudgeResponse, MeResponse, ReportRequest, ReportResponse, RunStats } from "../shared/types.ts";
import { localSummary } from "./report.ts";
import { errorScreen } from "./outcome.ts";
import { canonicalUrl, inScope } from "./scope.ts";

export interface Brain {
  readonly name: "netras" | "local" | "claude";
  /** The model, when the brain is Claude called with the tester's own key. */
  readonly model?: string;
  /** Calls the AI answered itself (not the built-in fallback); absent for the built-in rules. */
  readonly served?: { decide: number; judge: number; report: number; review?: number };
  /** Tokens and estimated cost by kind of call, for the run log; only a brain that pays per token has one. */
  usageReport?(): string | null;
  decide(req: DecideRequest): Promise<DecideResponse>;
  judge(req: JudgeRequest): Promise<JudgeResponse>;
  report(runId: string, findings: Finding[], stats: RunStats, scope: string[]): Promise<ReportResponse>;
  /**
   * A second opinion on security findings, judged from their recorded evidence: one review per finding id it could
   * judge. Only an AI brain has one; it never adds, removes or re-grades a finding.
   */
  review?(runId: string, findings: Finding[]): Promise<Map<string, FindingReview>>;
}

/** Findings the AI review looks at: everything security mode found, and the security categories other modes feed. */
const SECURITY_CATEGORIES = new Set(["vapt", "https-headers", "injection", "client-side", "session", "authn", "authz", "logic", "crypto", "error-handling"]);
export const isSecurityFinding = (f: Pick<Finding, "mode" | "category">): boolean => f.mode === "security" || SECURITY_CATEGORIES.has(f.category ?? "");

/** The service's ActionSummary.action string, e.g. `click n4 “Pricing”`, `navigate https://…`, `type n7 “Email”`. */
export function summarizeAction(a: Action, label?: string): string {
  const l = label ? ` “${label.slice(0, 40)}”` : "";
  switch (a.kind) {
    case "click":
      return `click ${a.target}${l}`;
    case "type":
      return `type ${a.target}${l}`;
    case "select":
      return `select ${a.target}${l} = ${a.value.slice(0, 40)}`;
    case "navigate":
      return `navigate ${a.url}`;
    case "key":
      return `key ${a.key}`;
    case "resize":
      return `resize ${a.width}x${a.height}`;
    case "submit":
      return `submit ${a.formId}${l}`;
    default:
      return a.kind;
  }
}

/** One history entry as a single line: `click n4 “Pricing” @ https://… → ok`. */
export function historyString(h: ActionSummary): string {
  return `${h.action}${h.url ? ` @ ${h.url}` : ""}${h.outcome ? ` → ${h.outcome}` : ""}`.slice(0, 1000);
}

/** Flattens run statistics into the service's `stats` map (number/string/boolean values, max 100 entries). */
export function flatStats(stats: RunStats): Record<string, number | string | boolean> {
  const out: Record<string, number | string | boolean> = { actions: stats.actions, pages: stats.pages, endpoints: stats.endpoints, durationSeconds: stats.durationSeconds };
  for (const [k, v] of Object.entries(stats.bySeverity)) out[`severity.${k}`] = v;
  for (const [k, v] of Object.entries(stats.byMode)) out[`mode.${k}`] = v;
  return out;
}

export class LocalBrain implements Brain {
  readonly name = "local" as const;
  async decide(req: DecideRequest): Promise<DecideResponse> {
    return localDecide(req);
  }

  async judge(req: JudgeRequest): Promise<JudgeResponse> {
    const issues: JudgeResponse["issues"] = [];
    const screen = errorScreen(`${req.page.title}\n${req.page.text}`);
    if (screen) issues.push({ severity: "major", title: "Page shows an error screen", detail: `The page ${screen}.` });
    if (!req.page.text.trim() && req.page.controls.length === 0) issues.push({ severity: "major", title: "Blank page", detail: "The page rendered no visible text and no controls." });
    if (!req.page.title.trim()) issues.push({ severity: "info", title: "Page has no title", detail: "The document has an empty <title>, which hurts navigation, history and screen readers." });
    return { issues };
  }

  async report(_runId: string, findings: Finding[], stats: RunStats, scope: string[]): Promise<ReportResponse> {
    return { summary: localSummary(findings, stats, scope) };
  }
}

function target(h: ActionSummary, verb: string): string | null {
  const m = new RegExp(`^${verb} (\\S+)`).exec(h.action);
  return m ? m[1]! : null;
}

/** The label a history entry quotes: `click n4 “Collapse sidebar”` → "Collapse sidebar". */
function quotedLabel(h: ActionSummary): string {
  return /“([^”]*)”/.exec(h.action)?.[1] ?? "";
}

// Opposite verbs of one toggle: pressing "Collapse sidebar" shows "Expand sidebar", which is the same control.
const TOGGLE_WORDS = /\b(collapse|expand|show|hide|open|close|more|less|maximi[sz]e|minimi[sz]e|restore|enable|disable)\b/gi;

/**
 * What identifies a control across reads. Element ids (n4…) are handed out afresh every time the page is read or
 * reloaded, so a control the spider already pressed would look new; its label does not change. Both states of a
 * toggle share one key, so the spider does not flip a sidebar open and shut for the whole run.
 */
export function controlKey(label: string): string {
  const k = label.toLowerCase().replace(TOGGLE_WORDS, "").replace(/[^\p{L}\p{N}]+/gu, " ").trim();
  return k || label.toLowerCase().trim();
}

/** Rule-based next action: unexplored safe controls on this page first, then unvisited in-scope links, then done. */
export function localDecide(req: DecideRequest): DecideResponse {
  const here = canonicalUrl(req.page.url);
  const historyHere = req.history.filter((h) => h.url && canonicalUrl(h.url) === here && target(h, "click"));
  const doneHere = new Set(historyHere.map((h) => target(h, "click")));
  const doneLabels = new Set(historyHere.map(quotedLabel).filter(Boolean).map(controlKey));
  const visited = new Set(req.history.filter((h) => h.url).map((h) => canonicalUrl(h.url!)));
  for (const h of req.history) {
    const u = target(h, "navigate");
    if (u) visited.add(canonicalUrl(u));
  }
  visited.add(here);
  if (req.budget.secondsLeft <= 2) return { action: { kind: "done" }, reason: "time budget used" };
  const safe = req.page.controls.filter((c) => !c.risky && !doneHere.has(c.id) && !(c.text && doneLabels.has(controlKey(c.text))));
  const nonLink = safe.find((c) => !c.href && c.role !== "textbox" && c.role !== "combobox" && c.tag !== "input" && c.tag !== "select" && c.tag !== "textarea");
  if (nonLink) return { action: { kind: "click", target: nonLink.id }, reason: `press the unexplored control "${nonLink.text}"` };
  const link = safe.find((c) => c.href && inScope(c.href, req.scope) && !visited.has(canonicalUrl(c.href)));
  if (link) return { action: { kind: "navigate", url: link.href! }, reason: `visit the unvisited page linked as "${link.text}"` };
  const field = safe.find((c) => (c.tag === "input" && c.inputType !== "password") || c.tag === "textarea");
  if (field && !req.history.some((h) => target(h, "type") === field.id)) return { action: { kind: "type", target: field.id, text: "test" }, reason: `try the field "${field.text}"` };
  return { action: { kind: "done" }, reason: "nothing new to try on this page" };
}

export class ServiceError extends Error {
  readonly status: number;
  readonly retryAfter: number;
  constructor(message: string, status: number, retryAfter = 0) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

/** Calls the Netras service API. Any failure falls back to the local brain for that call and is reported. */
export class RemoteBrain implements Brain {
  readonly name = "netras" as const;
  /** Calls answered by the service (not the fallback), for the run log and tests. */
  readonly served = { decide: 0, judge: 0, report: 0 };
  private failures = 0;
  private pausedUntil = 0;
  private historyAsStrings = false;
  private baseUrl: string;
  private licenceKey: string;
  private fallback: LocalBrain;
  private onWarn: (msg: string) => void;
  constructor(baseUrl: string, licenceKey: string, fallback: LocalBrain, onWarn: (msg: string) => void = () => {}) {
    this.baseUrl = baseUrl;
    this.licenceKey = licenceKey;
    this.fallback = fallback;
    this.onWarn = onWarn;
  }

  private async call<T>(path: string, body: unknown): Promise<T> {
    return serviceRequest<T>(this.baseUrl, this.licenceKey, path, "POST", body);
  }

  /** After a licence/plan/origin refusal or repeated failures the run stays on the local brain. */
  get degraded(): boolean {
    return this.failures >= 3;
  }

  private available(): boolean {
    return !this.degraded && Date.now() >= this.pausedUntil;
  }

  private fail(e: unknown, what: string) {
    const se = e instanceof ServiceError ? e : null;
    const msg = se ? `${se.status}: ${se.message}` : (e as Error).message;
    if (se && se.status === 429) {
      this.pausedUntil = Date.now() + Math.max(1, se.retryAfter || 5) * 1000;
      this.onWarn(`Netras service rate limit (${what}); using the built-in rules for ${Math.round((this.pausedUntil - Date.now()) / 1000)} s.`);
      return;
    }
    this.failures++;
    if (se && [401, 402, 403].includes(se.status)) this.failures = 3;
    const why = se?.status === 401 ? "licence invalid or revoked" : se?.status === 402 ? "plan limit reached" : se?.status === 403 ? "this extension is not allowed by the service" : msg;
    this.onWarn(`Netras service ${what} failed (${why}); using the built-in rules${this.degraded ? " for the rest of this run" : ""}.`);
  }

  async decide(req: DecideRequest): Promise<DecideResponse> {
    if (!this.available()) return this.fallback.decide(req);
    try {
      let r: DecideResponse;
      try {
        r = await this.call<DecideResponse>("/v1/decide", this.historyAsStrings ? { ...req, history: req.history.map(historyString) } : req);
      } catch (e) {
        // Compatibility: a service build that validates history entries differently from ARCHITECTURE.md
        // ({ action: string }) still accepts plain strings. Retry once that way and keep doing so for this run.
        if (!(e instanceof ServiceError && e.status === 400 && /history/i.test(e.message)) || this.historyAsStrings) throw e;
        this.historyAsStrings = true;
        r = await this.call<DecideResponse>("/v1/decide", { ...req, history: req.history.map(historyString) });
      }
      if (!r || !r.action || typeof r.action.kind !== "string") throw new Error("malformed decide response");
      this.served.decide++;
      return r;
    } catch (e) {
      this.fail(e, "decide");
      return this.fallback.decide(req);
    }
  }

  async judge(req: JudgeRequest): Promise<JudgeResponse> {
    const local = await this.fallback.judge(req);
    if (!this.available()) return local;
    try {
      const r = await this.call<JudgeResponse>("/v1/judge", req);
      this.served.judge++;
      const remote = Array.isArray(r.issues) ? r.issues : [];
      // Keep local issues the service did not also report (same title).
      return { issues: [...remote, ...local.issues.filter((l) => !remote.some((x) => x.title === l.title))] };
    } catch (e) {
      this.fail(e, "judge");
      return local;
    }
  }

  async report(runId: string, findings: Finding[], stats: RunStats, scope: string[]): Promise<ReportResponse> {
    if (!this.available()) return this.fallback.report(runId, findings, stats, scope);
    try {
      const body: ReportRequest = { runId, findings: findings.slice(0, 200).map(({ screenshot: _s, ...f }) => f), stats: flatStats(stats) };
      const r = await this.call<ReportResponse>("/v1/report", body);
      if (typeof r.summary !== "string" || !r.summary) throw new Error("empty summary");
      this.served.report++;
      return r;
    } catch (e) {
      this.fail(e, "report");
      return this.fallback.report(runId, findings, stats, scope);
    }
  }
}

export async function serviceRequest<T>(baseUrl: string, key: string, path: string, method: "GET" | "POST", body?: unknown, timeoutMs = 30000): Promise<T> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch(baseUrl.replace(/\/+$/, "") + path, {
      method,
      headers: { ...(key ? { Authorization: `Bearer ${key}` } : {}), ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: ctl.signal,
    });
    const text = await res.text();
    let json: unknown = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      /* not JSON */
    }
    if (!res.ok) throw new ServiceError((json as { error?: string } | null)?.error ?? `HTTP ${res.status}`, res.status, Number(res.headers.get("Retry-After")) || 0);
    return json as T;
  } catch (e) {
    if ((e as Error).name === "AbortError") throw new Error("timed out");
    throw e;
  } finally {
    clearTimeout(t);
  }
}

export function getMe(baseUrl: string, key: string): Promise<MeResponse> {
  return serviceRequest<MeResponse>(baseUrl, key, "/v1/me", "GET");
}

/** Human explanation of a service error for the panel. */
export function explainServiceError(e: unknown): string {
  if (e instanceof ServiceError) {
    const map: Record<number, string> = {
      401: "The licence key is invalid or has been revoked.",
      402: "Your plan's monthly limit is reached. Runs continue with the built-in rules.",
      403: "The service does not allow this extension (origin not allowed).",
      413: "The request was too large for the service.",
      429: `Rate limited by the service${e.retryAfter ? `; retry after ${e.retryAfter} s` : ""}. Runs continue with the built-in rules meanwhile.`,
    };
    return `${map[e.status] ?? `The service answered ${e.status}.`} (${e.message})`;
  }
  return `Could not reach the service: ${(e as Error).message}`;
}

/** Validates an action proposed by any brain against the page and scope before the engine performs it. */
export function validateAction(a: Action, page: { controls: { id: string; risky: boolean }[] }, scope: string[]): string | null {
  switch (a.kind) {
    case "click":
    case "type":
    case "select": {
      const c = page.controls.find((x) => x.id === a.target);
      if (!c) return `no control ${a.target} on this page`;
      if (c.risky) return `control ${a.target} is risky at this safety level`;
      return null;
    }
    case "navigate":
      return inScope(a.url, scope) ? null : `${a.url} is outside the scope`;
    case "resize":
      return a.width >= 200 && a.width <= 4000 && a.height >= 200 && a.height <= 4000 ? null : "size out of range";
    default:
      return null;
  }
}
