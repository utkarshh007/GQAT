// Report building: statistics, a local executive summary (used offline or when the service is unavailable), the
// self-contained HTML report and its download name. Pure, unit tested.
import type { Category, CheckId, CheckResult, Finding, Mode, ReviewVerdict, RunRecord, RunStats, Severity, SurfaceMap, SurfaceSource, SurfaceStatus } from "../shared/types.ts";
import { gqatLogo } from "../shared/logo.ts";
import { ALL_MODES, brainLabel, SEVERITIES } from "../shared/types.ts";
import { parseScopeEntry } from "./scope.ts";
import { typicalCvss } from "./cvss.ts";
import { buildChecks, CATEGORY_GROUPS, CATEGORY_NAMES, CATEGORY_ORDER, categoryOf, CHECKS_BY_MODE, enrichFinding } from "./knowledge.ts";

export function countBy<K extends string>(findings: Finding[], keys: readonly K[], get: (f: Finding) => K): Record<K, number> {
  const out = Object.fromEntries(keys.map((k) => [k, 0])) as Record<K, number>;
  for (const f of findings) out[get(f)] = (out[get(f)] ?? 0) + 1;
  return out;
}

export function buildStats(findings: Finding[], p: { actions: number; pages: number; endpoints: number; durationSeconds: number }): RunStats {
  return {
    actions: p.actions,
    pages: p.pages,
    endpoints: p.endpoints,
    durationSeconds: Math.round(p.durationSeconds),
    bySeverity: countBy<Severity>(findings, SEVERITIES, (f) => f.severity),
    byMode: countBy<Mode>(findings, ALL_MODES, (f) => f.mode),
  };
}

const MODE_NAMES: Record<Mode, string> = {
  explore: "Exploratory QA",
  functional: "Functional",
  ui: "UI/UX",
  monkey: "Monkey",
  api: "Component + API",
  audit: "Site audit",
  security: "Security",
};

export function modeName(m: Mode): string {
  return MODE_NAMES[m] ?? m;
}

/** Categories that are about security: these lead the summary. */
const SECURITY_CATEGORIES = new Set<Category>(["vapt", "https-headers", "injection", "client-side", "session", "authn", "authz", "logic", "crypto", "error-handling"]);
export function isSecurityFinding(f: Finding): boolean {
  return f.mode === "security" || SECURITY_CATEGORIES.has(categoryOf(f));
}

const SEV_RANK: Record<Severity, number> = { critical: 0, major: 1, minor: 2, info: 3 };
const plural = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;

/** A plain-language executive summary, written without the AI service. Security issues are mentioned first. */
export function localSummary(findings: Finding[], stats: RunStats, scope: string[], checks?: CheckResult[]): string {
  const s = stats.bySeverity;
  const where = scope.join(", ") || "the application";
  const mins = Math.max(1, Math.round(stats.durationSeconds / 60));
  const checkLine = checks?.length
    ? ` Of the ${checks.length} site checks, ${checks.filter((c) => c.status === "passed").length} passed, ${checks.filter((c) => c.status === "issues").length} found issues, ${checks.filter((c) => c.status === "partial").length} were only partly done and ${checks.filter((c) => c.status === "not-run").length} did not run.`
    : "";
  if (!findings.length) {
    return `GQAT tested ${where} for ${plural(mins, "minute")}, visiting ${plural(stats.pages, "page")} and performing ${stats.actions} actions. No defects were found in the areas it could reach.${checkLine} Coverage is limited to what was reachable within the time budget and safety level.`;
  }
  const bySev = (a: Finding, b: Finding) => SEV_RANK[a.severity] - SEV_RANK[b.severity];
  const security = findings.filter(isSecurityFinding).sort(bySev);
  const secSevere = security.filter((f) => f.severity === "critical" || f.severity === "major");
  const securityLine = security.length
    ? ` Security first: ${plural(security.length, "security issue")} ${security.length === 1 ? "was" : "were"} found (${secSevere.length} critical or major)${secSevere.length ? `, most importantly: ${secSevere.slice(0, 3).map((f) => f.title).join(" · ")}` : ""}.`
    : "";
  const shown = new Set(secSevere.slice(0, 3));
  const worst = findings.filter((f) => (f.severity === "critical" || f.severity === "major") && !shown.has(f)).sort(bySev).slice(0, 3);
  const lead =
    s.critical > 0
      ? `${plural(s.critical, "critical issue")} need${s.critical === 1 ? "s" : ""} attention before release`
      : s.major > 0
        ? `no critical issues were found, but ${plural(s.major, "major issue")} should be fixed`
        : "only minor and informational issues were found";
  const areas = (Object.entries(stats.byMode) as [Mode, number][])
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1])
    .map(([m, n]) => `${modeName(m)} (${n})`)
    .join(", ");
  const top = worst.length ? ` ${security.length ? "Other important issues" : "The most important"}: ${worst.map((f) => f.title).join(" · ")}.` : "";
  // Paragraphs (blank lines): the verdict, then security, then everything else.
  const rest = `${top}${checkLine} Findings by area: ${areas}.`.trim();
  return [`GQAT tested ${where} for ${plural(mins, "minute")}, visiting ${stats.pages} pages, performing ${stats.actions} actions and exercising ${stats.endpoints} API endpoints. It found ${findings.length} distinct issues (${s.critical} critical, ${s.major} major, ${s.minor} minor, ${s.info} informational); ${lead}.`, securityLine.trim(), rest].filter(Boolean).join("\n\n");
}

/**
 * The download name for a report, without extension: the tested site and the run's local date, e.g.
 * "shop.example.com-2026-11-16" ("localhost-3000-2026-11-16" keeps the port). Only characters every file system accepts.
 */
export function reportFileName(rec: Pick<RunRecord, "config" | "startedAt" | "coverage">): string {
  const entry = parseScopeEntry(rec.config.scope[0] ?? rec.coverage.pages[0] ?? "");
  const site = entry ? `${entry.host.replace(/^www\./, "")}${entry.port ? "-" + entry.port : ""}` : "";
  const safe = site.replace(/[^a-z0-9.-]+/g, "-").replace(/^[.-]+|[.-]+$/g, "").slice(0, 80) || "gqat-report";
  const d = new Date(rec.startedAt);
  if (Number.isNaN(d.getTime())) return safe;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${safe}-${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

/** Escapes everything, then turns `backtick` spans into <code> and line breaks into <br>. */
export function richText(s: string): string {
  return escapeHtml(s)
    .split("`")
    .map((part, i, all) => (i % 2 === 1 && i < all.length - 1 ? `<code>${part}</code>` : i % 2 === 1 ? "`" + part : part))
    .join("")
    .replace(/\r?\n/g, "<br>");
}

/** The scanner's four severities as the report grades them (the GQAT scale). */
export const GRADE: Record<Severity, string> = { critical: "CRITICAL", major: "HIGH", minor: "MEDIUM", info: "LOW" };
const SEV_COLOR: Record<Severity, string> = { critical: "#b00020", major: "#d4380d", minor: "#b7791f", info: "#4a6785" };
const SEV_WORDS: Record<Severity, { when: string; meaning: string }> = {
  critical: { when: "Fix now", meaning: "Something is broken or unsafe in a way that can hurt users or the business today: a crash, exposed data, a security hole. Do not release until it is fixed." },
  major: { when: "Fix before release", meaning: "A feature does not work properly or a real security weakness exists. Most users of that feature will notice." },
  minor: { when: "Fix soon", meaning: "A small problem: cosmetic, a usability annoyance or a hardening improvement. Plan it into normal work." },
  info: { when: "Good to know", meaning: "Not a defect on its own, but worth reviewing: a missing best practice or something to keep an eye on." },
};
const REVIEW_WORDS: Record<ReviewVerdict, { label: string; means: string }> = {
  confirmed: { label: "Confirmed", means: "The recorded evidence proves the issue." },
  likely: { label: "Likely", means: "The evidence points to a real issue but does not prove it." },
  doubtful: { label: "Doubtful — check by hand", means: "The evidence is weak or has a harmless explanation: confirm it by hand before acting on it." },
};
/** The AI review's verdict as a label, or nothing when the finding was not reviewed. */
const aiTag = (f: Finding): string =>
  f.aiReview ? `<span class="tag ai-${escapeHtml(f.aiReview.verdict)}" title="${escapeHtml(f.aiReview.note)}">AI: ${escapeHtml(REVIEW_WORDS[f.aiReview.verdict].label)}</span>` : "";
const STATUS_TEXT: Record<CheckResult["status"], string> = { passed: "✓ Passed", issues: "⚠ Issues found", partial: "◐ Partly done", "not-run": "– Not run" };
const BUTTON_RESULT: Record<string, string> = { worked: "Worked", "no-effect": "Nothing happened", error: "Error", "skipped-risky": "Skipped for safety", disabled: "Disabled (not judged)" };

/**
 * The release readiness score, 0–100: each severity takes away a share of the score that grows with the number of
 * findings but never beyond that severity's cap, so one more minor issue cannot outweigh a critical one and a long list
 * of small issues cannot reach zero on its own. Caps: critical 45, major 25, minor 12, info 3; each finding takes
 * 30% / 15% / 8% / 4% of what is left of its severity's cap.
 */
export const SCORE_RULES: Record<Severity, { cap: number; rate: number }> = {
  critical: { cap: 45, rate: 0.3 },
  major: { cap: 25, rate: 0.15 },
  minor: { cap: 12, rate: 0.08 },
  info: { cap: 3, rate: 0.04 },
};
export type Readiness = { score: number; band: string; verdict: string };
export function readinessScore(counts: Record<Severity, number>): Readiness {
  const lost = SEVERITIES.reduce((sum, s) => sum + SCORE_RULES[s].cap * (1 - Math.pow(1 - SCORE_RULES[s].rate, counts[s] ?? 0)), 0);
  const score = Math.max(0, Math.min(100, Math.round(100 - lost)));
  // A critical finding always blocks an unconditional pass, whatever the score.
  const [band, verdict] =
    score >= 90 && !counts.critical
      ? ["Pass", "Release ready"]
      : score >= 70
        ? ["Conditional Pass", "Action Required"]
        : score >= 50
          ? ["At Risk", "Fix Before Release"]
          : ["Fail", "Not Release Ready"];
  return { score, band, verdict };
}

/** Categories that belong to the Security Assessment section, whichever mode found them. */
const SECURITY_SECTION = SECURITY_CATEGORIES;

/** OWASP Top 10 (2021) entry for a security category, used when a finding's references do not name one. */
const OWASP_BY_CATEGORY: Partial<Record<Category, string>> = {
  "https-headers": "A05:2021 – Security Misconfiguration",
  vapt: "A05:2021 – Security Misconfiguration",
  injection: "A03:2021 – Injection",
  "client-side": "A03:2021 – Injection",
  session: "A07:2021 – Identification and Authentication Failures",
  authn: "A07:2021 – Identification and Authentication Failures",
  authz: "A01:2021 – Broken Access Control",
  logic: "A04:2021 – Insecure Design",
  crypto: "A02:2021 – Cryptographic Failures",
  "error-handling": "A05:2021 – Security Misconfiguration",
};

/** Kinds whose OWASP Top 10 entry differs from their category default. */
const OWASP_BY_KIND: Record<string, string> = {
  "reflected-xss": "A03:2021 – Injection",
  "open-redirect": "A01:2021 – Broken Access Control",
  "missing-csrf-token": "A01:2021 – Broken Access Control",
  "api-no-auth": "A01:2021 – Broken Access Control",
  "insecure-form-action": "A02:2021 – Cryptographic Failures",
  "sensitive-data-in-url": "A04:2021 – Insecure Design",
  "token-in-storage": "A04:2021 – Insecure Design",
  "not-https": "A02:2021 – Cryptographic Failures",
  "weak-tls": "A02:2021 – Cryptographic Failures",
  "mixed-content": "A02:2021 – Cryptographic Failures",
};

/** The standards a finding maps to: CWE and OWASP entries named by its references, else the category's OWASP entry. */
export function standardsOf(f: Finding & { category?: Category }): string[] {
  const refs = f.references ?? [];
  const cwes = [...new Set(refs.map((u) => /cwe\.mitre\.org\/data\/definitions\/(\d+)/i.exec(u)?.[1]).filter(Boolean))].map((n) => `CWE-${n}`);
  const top10 = [...new Set(refs.map((u) => /owasp\.org\/Top10\/(A\d\d)_2021-([^/]+)/i.exec(u)).filter(Boolean).map((m) => `${m![1]}:2021 – ${m![2]!.replace(/_/g, " ")}`))];
  const api = [...new Set(refs.map((u) => /API-Security\/editions\/2023\/en\/0xa(\d+)-([^/]+)/i.exec(u)).filter(Boolean).map((m) => `API${m![1]}:2023 – ${m![2]!.replace(/-/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())}`))];
  const fallback = top10.length ? undefined : (OWASP_BY_KIND[f.kind] ?? (f.category ? OWASP_BY_CATEGORY[f.category] : undefined));
  return [...cwes, ...(top10.length ? top10.map((t) => `OWASP ${t}`) : fallback ? [`OWASP ${fallback}`] : []), ...api.map((a) => `OWASP ${a}`)];
}

/** The report's numbered test-mode sections, in template order. */
type SectionDef = { mode: Mode; no: string; title: string; prefix: string; covered: string; scope: string };
const MODE_SECTIONS: SectionDef[] = [
  { mode: "explore", no: "02", title: "Exploratory QA", prefix: "EXP", covered: "Navigation, links and buttons", scope: "Autonomous exploration of the application: GQAT follows links, presses buttons and watches every page it reaches for errors, broken links, failed requests and crashes." },
  { mode: "functional", no: "03", title: "Functional Testing", prefix: "FNC", covered: "Forms, inputs and core flows", scope: "Forms and core user flows: whether each form accepts valid input, refuses invalid or harmful input and tells the user clearly what happened." },
  { mode: "ui", no: "04", title: "UI/UX & Cross-Viewport Audit", prefix: "UIX", covered: "Layout, accessibility, viewports", scope: "Layout, accessibility and responsiveness: each page is checked at phone, tablet and desktop widths for overlapping or cut-off content, horizontal scrolling and accessibility barriers." },
  { mode: "monkey", no: "05", title: "Monkey Testing (Seeded Chaos)", prefix: "MNK", covered: "Seeded random interaction", scope: "Random but reproducible interaction — clicks, typing and navigation — to find crashes and states the design did not anticipate. The sequence is driven by a seed, so the same choices can be replayed." },
  { mode: "api", no: "06", title: "Component + API Fuzzing", prefix: "API", covered: "Recorded API calls", scope: "The application's own API calls, recorded while the site was used and replayed with unexpected and malformed values to see how the back end copes." },
];
const OWNERS: Record<Mode | "security", string> = {
  explore: "Product engineering",
  functional: "Product engineering",
  ui: "Frontend / UX",
  monkey: "Frontend engineering",
  api: "Backend engineering",
  audit: "Web platform & content",
  security: "Security & backend engineering",
};

/** The Site Audit's four groups of checks (template section 07). */
const AUDIT_GROUPS: { name: string; checks: CheckId[] }[] = [
  { name: "Headers & Crawlers", checks: ["https-headers", "general-headers", "robots"] },
  { name: "Brand & Metadata", checks: ["favicon", "page-titles", "icons", "logo"] },
  { name: "Policies & Consent", checks: ["policies", "cookie-banner"] },
  { name: "Navigation & Browsers", checks: ["broken-links", "buttons", "header-footer", "responsive", "browsers"] },
];

/** Initials for the report reference ID: "Mega Foods" gives "MF", "shop.example.com" gives "SE". */
function initials(name: string): string {
  const words = name
    .replace(/^https?:\/\//i, "")
    .replace(/^www\./i, "")
    .split(/[^A-Za-z0-9]+/)
    .filter((w) => w && !/^(com|org|net|io|co|in|uk|app|dev|localhost|\d+)$/i.test(w));
  const s = (words.length > 1 ? words.slice(0, 2).map((w) => w[0]) : [words[0]?.slice(0, 2) ?? "XX"]).join("").toUpperCase();
  return s.padEnd(2, "X");
}

/** The report's reference ID, e.g. "NTR-2026-1209-MF": the assessment date and the client's initials. */
export function reportReference(r: Pick<RunRecord, "startedAt" | "config">): string {
  const d = new Date(r.startedAt);
  const pad = (n: number) => String(n).padStart(2, "0");
  const date = Number.isNaN(d.getTime()) ? "0000-0000" : `${d.getFullYear()}-${pad(d.getMonth() + 1)}${pad(d.getDate())}`;
  return `NTR-${date}-${initials(clientName(r))}`;
}

/** Who the report is for: the name given when the scan started, else the tested site's host. */
export function clientName(r: Pick<RunRecord, "config">): string {
  const given = r.config.preparedFor?.trim();
  if (given) return given;
  const entry = parseScopeEntry(r.config.scope[0] ?? "");
  return entry ? entry.host.replace(/^www\./, "") : r.config.scope[0] || "the client";
}

type Enriched = Finding & { category: Category };

type CatGroup = { id: string; name: string; cats: Category[] };

/**
 * The record's findings, enriched (old records lack the explanations), in the report's reading order: by group
 * (security, functionality, experience, site health, AI review), within a group the category with the most severe
 * findings first (then the fixed category order), within a category by severity. Findings are numbered in this order,
 * so the index, the category sections and the finding numbers all run in the same sequence.
 */
export function orderedFindings(r: RunRecord): { findings: Enriched[]; groups: CatGroup[] } {
  const all = r.findings.map((f, i) => ({ f: enrichFinding(f) as Enriched, i }));
  const byCat = new Map<Category, { f: Enriched; i: number }[]>();
  for (const x of all) byCat.set(x.f.category, [...(byCat.get(x.f.category) ?? []), x]);
  // Severity profile of a category: [critical, major, minor, info] counts, compared most severe first.
  const profile = (c: Category) => SEVERITIES.map((s) => byCat.get(c)!.filter((x) => x.f.severity === s).length);
  const worseFirst = (a: Category, b: Category) => {
    const [pa, pb] = [profile(a), profile(b)];
    for (let k = 0; k < pa.length; k++) if (pa[k] !== pb[k]) return pb[k]! - pa[k]!;
    return CATEGORY_ORDER.indexOf(a) - CATEGORY_ORDER.indexOf(b);
  };
  const grouped = new Set(CATEGORY_GROUPS.flatMap((g) => g.categories));
  const groups: CatGroup[] = [
    ...CATEGORY_GROUPS.map((g) => ({ id: g.id, name: g.name, cats: g.categories.filter((c) => byCat.has(c)) })),
    // Categories from newer versions that no group lists yet still appear, at the end.
    { id: "other", name: "Other findings", cats: [...byCat.keys()].filter((c) => !grouped.has(c)) },
  ]
    .map((g) => ({ ...g, cats: [...g.cats].sort(worseFirst) }))
    .filter((g) => g.cats.length);
  const findings = groups.flatMap((g) => g.cats.flatMap((c) => byCat.get(c)!.sort((a, b) => SEV_RANK[a.f.severity] - SEV_RANK[b.f.severity] || a.i - b.i).map((x) => x.f)));
  return { findings, groups };
}

/** The 16 checks: as recorded, or (for records made before checks existed) derived from the modes that ran. */
export function checksOf(r: RunRecord): CheckResult[] {
  if (r.checks?.length) return r.checks;
  return buildChecks(r.findings, r.config.modes.flatMap((m) => CHECKS_BY_MODE[m] ?? []));
}

/**
 * Where each finding is reported and its ID: security categories go to the Security Assessment (SEC-001…), whichever
 * mode found them; everything else to its mode's section (EXP-01, FNC-01, UIX-01, MNK-01, API-01, AUD-01), and the
 * non-security observations made during security testing to SEC-OBS-01…. Within a section, most severe first.
 */
export type SectionKey = Mode | "security-other";
export function findingCodes(r: RunRecord): { findings: Enriched[]; section: Map<Enriched, SectionKey>; code: Map<Enriched, string>; bySection: Map<SectionKey, Enriched[]> } {
  const { findings } = orderedFindings(r);
  const section = new Map<Enriched, SectionKey>();
  const bySection = new Map<SectionKey, Enriched[]>();
  for (const f of findings) {
    const key: SectionKey = SECURITY_SECTION.has(f.category) ? "security" : f.mode === "security" ? "security-other" : f.mode;
    section.set(f, key);
    bySection.set(key, [...(bySection.get(key) ?? []), f]);
  }
  const code = new Map<Enriched, string>();
  const prefix: Record<SectionKey, string> = { ...Object.fromEntries(MODE_SECTIONS.map((s) => [s.mode, s.prefix])), audit: "AUD", security: "SEC", "security-other": "SEC-OBS" } as Record<SectionKey, string>;
  for (const [key, list] of bySection) {
    list.sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || findings.indexOf(a) - findings.indexOf(b));
    list.forEach((f, i) => code.set(f, `${prefix[key]}-${String(i + 1).padStart(key === "security" ? 3 : 2, "0")}`));
  }
  return { findings, section, code, bySection };
}

/** The downloadable report: one self-contained HTML file (inline CSS, screenshots as data URLs, no scripts needed). */
export function buildHtmlReport(r: RunRecord): string {
  const e = escapeHtml;
  const { findings, code, bySection } = findingCodes(r);
  const checks = checksOf(r);
  const sev = countBy<Severity>(findings, SEVERITIES, (f) => f.severity);
  const total = findings.length;
  const buttons = r.coverage.buttons ?? [];
  const ran = new Set(r.config.modes);
  const ref = reportReference(r);
  const client = clientName(r);
  const readiness = readinessScore(sev);
  const when = (iso: string) => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("en-GB", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  };
  const day = (iso: string) => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString("en-GB", { day: "2-digit", month: "long", year: "numeric" });
  };
  const mins = Math.max(1, Math.round(r.stats.durationSeconds / 60));
  const grade = (s: Severity) => `<span class="grade g-${s}">${GRADE[s]}</span>`;
  const idLink = (f: Enriched) => `<a class="fid" href="#${e(code.get(f)!)}">${e(code.get(f)!)}</a>`;
  const route = (u: string) => {
    try {
      const x = new URL(u);
      return x.pathname + x.search + x.hash || "/";
    } catch {
      return u || "–";
    }
  };
  const pageLink = (u: string) => (/^https?:\/\//i.test(u) ? `<a href="${e(u)}">${e(u)}</a>` : e(u || "–"));
  const list = (items: string[], empty: string) => (items.length ? `<ul class="cov">${items.map((i) => `<li>${e(i)}</li>`).join("")}</ul>` : `<p class="muted">${empty}</p>`);
  const shotOf = (f: Finding) => (f.screenshot && /^data:image\/(png|jpe?g|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(f.screenshot) ? `<img class="shot" alt="Screenshot of ${e(f.title)}" src="${f.screenshot}">` : "");
  const refsOf = (f: Finding) => (f.references ?? []).map((u) => (/^https:\/\//i.test(u) ? `<li><a href="${e(u)}">${e(u)}</a></li>` : `<li>${e(u)}</li>`)).join("");
  const activity = (m: Mode) => r.modeActivity?.[m];

  // ---- Status of each test mode, as the executive summary's table shows it.
  const statusOf = (fs: Finding[], selected: boolean): { label: string; cls: string } => {
    if (!selected) return { label: "NOT RUN", cls: "st-none" };
    if (fs.some((f) => f.severity === "critical")) return { label: "CRITICAL", cls: "st-crit" };
    if (fs.some((f) => f.severity === "major")) return { label: "HIGH RISK", cls: "st-high" };
    if (fs.some((f) => f.severity === "minor")) return { label: "ATTENTION", cls: "st-warn" };
    if (fs.length) return { label: "PASS (MINOR)", cls: "st-pass" };
    return { label: "PASS", cls: "st-pass" };
  };
  const status = (s: { label: string; cls: string }) => `<span class="status ${s.cls}">${s.label}</span>`;
  const checksRun = (m: Mode) => {
    const a = activity(m);
    const own = CHECKS_BY_MODE[m] ?? [];
    const done = own.filter((c) => checks.find((x) => x.id === c && x.status !== "not-run")).length;
    const parts = [...(own.length > 2 ? [`${done}/${own.length} checks`] : []), ...(a ? [plural(a.actions, "action"), plural(a.pages, "page")] : [])];
    return parts.join(" · ") || (ran.has(m) ? "Ran" : "—");
  };
  const auditFindings = bySection.get("audit") ?? [];
  const secFindings = bySection.get("security") ?? [];
  const secOther = bySection.get("security-other") ?? [];
  const execRows = [
    ...MODE_SECTIONS.map((s, i) => {
      const fs = bySection.get(s.mode) ?? [];
      const covered = s.mode === "monkey" ? `${s.covered} (seed ${r.config.seed})` : s.mode === "api" ? `${s.covered} (${plural(r.coverage.endpoints.length, "endpoint")})` : s.covered;
      return `<tr><td class="no">${String(i + 1).padStart(2, "0")}</td><td><a href="#sec-${s.no}">${e(s.title)}</a><div class="sub">${e(covered)}</div></td><td>${e(checksRun(s.mode))}</td><td class="num">${fs.length}</td><td>${status(statusOf(fs, ran.has(s.mode)))}</td></tr>`;
    }),
    `<tr><td class="no">06</td><td><a href="#sec-07">Site Audit</a><div class="sub">${plural((CHECKS_BY_MODE.audit ?? []).length, "site check")}</div></td><td>${e(checksRun("audit"))}</td><td class="num">${auditFindings.length}</td><td>${status(statusOf(auditFindings, ran.has("audit")))}</td></tr>`,
    `<tr><td class="no">07</td><td><a href="#sec-08">Security Assessment</a><div class="sub">OWASP Top 10 / WSTG safe probes</div></td><td>${e(checksRun("security"))}</td><td class="num">${secFindings.length}</td><td>${status(statusOf(secFindings, ran.has("security") || secFindings.length > 0))}</td></tr>`,
  ].join("");

  // ---- A findings table for one section: ID | Observation & Affected Route | Severity | Recommended Fix.
  const findingTable = (fs: Enriched[], none: string) =>
    fs.length
      ? `<table class="grid ftable"><thead><tr><th class="idc">ID</th><th>Observation &amp; Affected Route</th><th class="sevc">Severity</th><th>Recommended Fix</th></tr></thead><tbody>${fs
          .map(
            (f) =>
              `<tr class="avoid"><td class="idc">${idLink(f)}</td><td><b>${e(f.title)}</b>${aiTag(f) ? ` ${aiTag(f)}` : ""}<div class="obs">${richText(f.detail || "")}</div><div class="route">Route: <code>${e(route(f.url))}</code></div></td><td class="sevc">${grade(f.severity)}</td><td>${richText(f.remediation ?? "")}</td></tr>`,
          )
          .join("")}</tbody></table>`
      : `<p class="none">${none}</p>`;
  const scopeLine = (m: Mode, text: string) => {
    const a = activity(m);
    const did = a ? ` GQAT spent ${plural(Math.max(1, Math.round(a.seconds / 60)), "minute")} in this mode, took ${plural(a.actions, "action")} and visited ${plural(a.pages, "page")}.` : "";
    return `<p class="scope"><b>Scope:</b> ${e(text)}${e(did)}</p>`;
  };
  const modeSections = MODE_SECTIONS.map((s) => {
    const fs = bySection.get(s.mode) ?? [];
    const extra = s.mode === "monkey" ? ` Seed: ${r.config.seed}.` : s.mode === "api" ? ` ${plural(r.coverage.endpoints.length, "recorded API endpoint")} in this run.` : "";
    const body = ran.has(s.mode)
      ? `${scopeLine(s.mode, s.scope + extra)}\n${findingTable(fs, "No issues were found in this mode.")}`
      : `<p class="scope"><b>Scope:</b> ${e(s.scope)}</p><p class="none">Not selected for this assessment.</p>`;
    return `<section class="part" id="sec-${s.no}"><h2><span class="n">${s.no}</span> ${e(s.title)}</h2>\n${body}</section>`;
  }).join("\n");

  // ---- 07 Site audit: the four groups of checks, then the observations.
  const checkById = new Map(checks.map((c) => [c.id, c]));
  const mark: Record<CheckResult["status"], string> = { passed: "✓", issues: "⚠", partial: "◐", "not-run": "–" };
  const auditRows = AUDIT_GROUPS.map((g) => {
    const cs = g.checks.map((id) => checkById.get(id)).filter((c): c is CheckResult => !!c);
    const fs = findings.filter((f) => g.checks.includes(f.category as CheckId));
    const result = cs.every((c) => c.status === "not-run")
      ? status({ label: "NOT RUN", cls: "st-none" })
      : cs.some((c) => c.status === "issues")
        ? status({ label: "ISSUES", cls: fs.some((f) => f.severity === "critical" || f.severity === "major") ? "st-high" : "st-warn" })
        : cs.some((c) => c.status === "partial" || c.status === "not-run")
          ? status({ label: "PARTIAL", cls: "st-warn" })
          : status({ label: "PASS", cls: "st-pass" });
    const items = cs.map((c) => `<li class="ck-${c.status}">${mark[c.status]} ${e(c.name)}${c.findings ? ` (${c.findings})` : ""}</li>`).join("");
    const shown = fs.slice(0, 4);
    const action = fs.length
      ? `${shown.map((f) => `${idLink(f)} ${e(f.title)}`).join("<br>")}${fs.length > shown.length ? `<br><span class="muted">+ ${fs.length - shown.length} more: ${fs.slice(shown.length).map(idLink).join(", ")}</span>` : ""}`
      : cs.some((c) => c.status === "partial")
        ? e(cs.filter((c) => c.status === "partial").map((c) => `${c.name}: ${c.note ?? "partly done"}`).join(" · "))
        : "None";
    return `<tr class="avoid"><td><b>${e(g.name)}</b></td><td><ul class="ck">${items}</ul></td><td>${result}</td><td>${action}</td></tr>`;
  }).join("");
  const auditSection = `<section class="part page" id="sec-07"><h2><span class="n">07</span> Site Audit</h2>
${ran.has("audit") ? scopeLine("audit", "A checklist of site essentials: security and general headers, crawler files, favicon, titles, icons and logo, policy pages, cookie consent, header and footer, responsiveness, browser compatibility and broken links.") : `<p class="scope"><b>Scope:</b> A checklist of site essentials. The Site audit mode was not selected, so only the checks other modes ran are shown.</p>`}
<table class="grid"><thead><tr><th>Audit Category</th><th>Verified Items</th><th>Result</th><th>Action Required</th></tr></thead><tbody>${auditRows}</tbody></table>
${ran.has("audit") || auditFindings.length ? `<h3>Site audit observations</h3>\n${findingTable(auditFindings, "No other site audit observations.")}` : ""}
</section>`;

  // ---- 08 Security assessment: one card per finding.
  const secCard = (f: Enriched) => {
    const id = code.get(f)!;
    const cvss = typicalCvss(f.kind);
    const std = standardsOf(f);
    const poc = [
      `# ${id} · ${f.kind}`,
      `Target:   ${f.url || "(not recorded)"}`,
      `Observed: ${f.detail || f.title}`,
      ...(f.steps.length ? ["", "Reproduce:", ...f.steps.map((s, i) => `  ${i + 1}. ${s}`)] : []),
    ].join("\n");
    return `<article class="sec" id="${e(id)}">
<h3>${e(id)} — ${e(f.title)}</h3>
<table class="attr"><tbody>
<tr><th>Severity &amp; CVSS v3.1</th><td>${grade(f.severity)} ${cvss ? `<b>${cvss.score.toFixed(1)}</b> (${cvss.rating}) <code>${e(cvss.vector)}</code> <span class="muted">typical base score for this weakness</span>` : '<span class="muted">Not scored (hardening or informational item)</span>'}</td></tr>
<tr><th>Standards Mapping</th><td>${std.length ? e(std.join(" · ")) : '<span class="muted">—</span>'}</td></tr>
<tr><th>Affected Endpoint</th><td><code>${e(f.url || "–")}</code></td></tr>
<tr><th>Remediation Status</th><td><span class="status st-open">OPEN</span> <span class="muted">Close after a re-test no longer reports it.</span></td></tr>
${f.aiReview ? `<tr><th>AI Review</th><td>${aiTag(f)} ${e(f.aiReview.note)} <span class="muted">${e(REVIEW_WORDS[f.aiReview.verdict].means)} Judged by ${e(f.aiReview.model ?? "the AI brain")}. The severity is the scanner's own.</span></td></tr>` : ""}
<tr><th>Detected</th><td>${e(modeName(f.mode))} mode · ${e(CATEGORY_NAMES[f.category] ?? f.category)} · ${e(when(f.at))}</td></tr>
</tbody></table>
<h4>Observation</h4><p>${richText(f.detail || f.title)}</p>${f.explanation ? `<p class="muted">${richText(f.explanation)}</p>` : ""}
<h4>Business Impact</h4><p>${richText(f.impact ?? "")}</p>
<h4>Proof of Concept</h4><pre class="poc">${e(poc)}</pre>
<h4>Recommended Remediation</h4><p>${richText(f.remediation ?? "")}</p>
${refsOf(f) ? `<h4>References</h4><ul class="refs">${refsOf(f)}</ul>` : ""}
${shotOf(f)}
</article>`;
  };
  const securitySection = `<section class="part page" id="sec-08"><h2><span class="n">08</span> Security Assessment</h2>
<p class="scope"><b>Scope:</b> ${e(ran.has("security") ? "Safe, non-destructive probes for the OWASP Top 10 and the OWASP Web Security Testing Guide areas: transport and headers, injection, client-side weaknesses, sessions, authentication, authorization, business logic, cryptography and error handling. Probes stop at proof that a weakness exists. They never exploit it, guess passwords or overload the site." : "The Security mode was not selected. The findings below are the security issues other modes observed (for example headers seen by the site audit).")}${activity("security") ? e(` GQAT spent ${plural(Math.max(1, Math.round(activity("security")!.seconds / 60)), "minute")} on security testing and took ${plural(activity("security")!.actions, "action")}.`) : ""} Safety level: <b>${e(r.config.safety)}</b>.</p>
${secFindings.length ? `<table class="grid"><thead><tr><th class="idc">ID</th><th>Finding</th><th class="sevc">Severity</th><th>CVSS</th></tr></thead><tbody>${secFindings.map((f) => `<tr><td class="idc">${idLink(f)}</td><td>${e(f.title)} ${aiTag(f)}</td><td class="sevc">${grade(f.severity)}</td><td>${typicalCvss(f.kind)?.score.toFixed(1) ?? "–"}</td></tr>`).join("")}</tbody></table>\n${secFindings.map(secCard).join("\n")}` : `<p class="none">${ran.has("security") ? "No security weaknesses were found by the probes that ran." : "No security findings."}</p>`}
${secOther.length ? `<h3>Other observations during security testing</h3>\n${findingTable(secOther, "")}` : ""}
</section>`;

  // ---- 09 Roadmap: phases by severity.
  const phases: { name: string; window: string; sev: Severity }[] = [
    { name: "Phase 1", window: "Days 1–2", sev: "critical" },
    { name: "Phase 2", window: "Days 3–7", sev: "major" },
    { name: "Phase 3", window: "Days 8–21", sev: "minor" },
    { name: "Backlog", window: "Next release cycle", sev: "info" },
  ];
  const ownerOf = (f: Enriched): string => {
    const key = SECURITY_SECTION.has(f.category) ? "security" : f.mode;
    return OWNERS[key];
  };
  // A list of IDs with runs of three or more consecutive IDs shortened to a range: "SEC-011 – SEC-039".
  const idList = (fs: Enriched[]) => {
    const parsed = fs.map((f) => ({ f, m: /^(.*)-(\d+)$/.exec(code.get(f)!)! }));
    const out: string[] = [];
    for (let i = 0; i < parsed.length; ) {
      let j = i;
      while (j + 1 < parsed.length && parsed[j + 1]!.m[1] === parsed[i]!.m[1] && Number(parsed[j + 1]!.m[2]) === Number(parsed[j]!.m[2]) + 1) j++;
      out.push(j - i >= 2 ? `${idLink(parsed[i]!.f)}&nbsp;–&nbsp;${idLink(parsed[j]!.f)}` : parsed.slice(i, j + 1).map((x) => idLink(x.f)).join(", "));
      i = j + 1;
    }
    return out.join(", ");
  };
  const roadmapRows = phases
    .map((p) => {
      // Security fixes lead each phase, then the other sections in ID order.
      const secFirst = (f: Enriched) => (code.get(f)!.startsWith("SEC-") && !code.get(f)!.startsWith("SEC-OBS") ? 0 : 1);
      const fs = findings.filter((f) => f.severity === p.sev).sort((a, b) => secFirst(a) - secFirst(b) || code.get(a)!.localeCompare(code.get(b)!, "en", { numeric: true }));
      if (!fs.length) return "";
      const shown = fs.slice(0, 6);
      const owners = [...new Set(fs.map(ownerOf))];
      const modes = [...new Set(fs.map((f) => (SECURITY_SECTION.has(f.category) ? "security" : f.mode)))].map((m) => modeName(m as Mode));
      return `<tr class="avoid"><td><b>${p.name}</b><div class="sub">${p.window}</div>${grade(p.sev)}</td><td><ul class="actions">${shown.map((f) => `<li>${e(f.title)}</li>`).join("")}${fs.length > shown.length ? `<li class="muted">and ${plural(fs.length - shown.length, "more item")}</li>` : ""}</ul></td><td class="ids">${idList(fs)}</td><td>${e(owners.join(" · "))}<div class="sub">Verify: re-run the ${e(modes.join(", "))} test${modes.length > 1 ? "s" : ""}. These IDs must not reappear.</div></td></tr>`;
    })
    .join("");

  // ---- Appendix: full details of the findings that sections 02–07 show as table rows.
  const block = (label: string, body: string, cls = "") => `<div class="blk${cls ? " " + cls : ""}"><h4>${label}</h4>${body}</div>`;
  const detailCard = (f: Enriched) => `<article class="finding avoid" id="${e(code.get(f)!)}" style="border-left-color:${SEV_COLOR[f.severity]}">
  <header><span class="fcode">${e(code.get(f)!)}</span>${grade(f.severity)}<span class="tag">${e(CATEGORY_NAMES[f.category] ?? f.category)}</span><span class="tag">${e(modeName(f.mode))}</span>${aiTag(f)}<h3>${e(f.title)}</h3></header>
  ${block("What we found", `<p>${richText(f.detail || f.title)}</p><p class="meta">Page: ${pageLink(f.url)} · Found ${e(when(f.at))} · Kind: <code>${e(f.kind)}</code></p>`)}
  ${f.aiReview ? block(`AI review: ${e(REVIEW_WORDS[f.aiReview.verdict].label)}`, `<p>${e(f.aiReview.note)}</p><p class="by">${e(REVIEW_WORDS[f.aiReview.verdict].means)} Judged by ${e(f.aiReview.model ?? "the AI brain")} from the evidence above. The severity is the scanner's own.</p>`, "ai") : ""}
  ${block("What this means", `<p>${richText(f.explanation ?? "")}</p>`, "plain")}
  ${block("Impact", `<p>${richText(f.impact ?? "")}</p>`, "impact")}
  ${block("How to fix", `<p>${richText(f.remediation ?? "")}</p>`, "fix")}
  ${block("Steps to reproduce", f.steps.length ? `<ol>${f.steps.map((s) => `<li>${e(s)}</li>`).join("")}</ol>` : '<p class="muted">No steps recorded.</p>')}
  ${refsOf(f) ? block("References", `<ul class="refs">${refsOf(f)}</ul>`) : ""}
  ${shotOf(f)}
</article>`;
  const detailed = findings.filter((f) => !SECURITY_SECTION.has(f.category)).sort((a, b) => code.get(a)!.localeCompare(code.get(b)!, "en", { numeric: true }));

  const checkRows = checks
    .map((c, i) => `<tr class="st-${e(String(c.status))}"><td class="no">${i + 1}</td><td>${e(c.name)}</td><td class="cstatus">${STATUS_TEXT[c.status] ?? e(String(c.status))}</td><td class="num">${c.findings}</td><td>${e(c.note ?? "")}</td></tr>`)
    .join("");
  const buttonTable = buttons.length
    ? `<table class="grid"><thead><tr><th>Page</th><th>Button</th><th>Result</th></tr></thead><tbody>${buttons
        .map((b) => `<tr><td class="url">${e(b.page)}</td><td>${e(b.label || "(no label)")}</td><td class="br-${e(b.result)}">${e(BUTTON_RESULT[b.result] ?? b.result)}</td></tr>`)
        .join("")}</tbody></table>`
    : '<p class="muted">Button-by-button results were not recorded for this run.</p>';
  const sevScale = SEVERITIES.map((s) => `<tr><td>${grade(s)}</td><td><b>${SEV_WORDS[s].when}.</b> ${e(SEV_WORDS[s].meaning)}</td></tr>`).join("");
  const scoreRules = SEVERITIES.map((s) => `${GRADE[s]} up to ${SCORE_RULES[s].cap} points (${Math.round(SCORE_RULES[s].rate * 100)}% of what is left per finding)`).join(" · ");

  const toc = [
    ["01", "sec-01", "Executive Summary"],
    ...MODE_SECTIONS.map((s) => [s.no, `sec-${s.no}`, s.title]),
    ["07", "sec-07", "Site Audit"],
    ["08", "sec-08", "Security Assessment"],
    ["09", "sec-09", "Prioritized Remediation Roadmap"],
    ["10", "sec-10", "Formal Attestation & Sign-Off"],
    ["A", "app-checks", `Appendix A — The ${checks.length} site checks`],
    ["B", "app-details", "Appendix B — Finding details and evidence"],
    ["C", "app-buttons", "Appendix C — Button coverage"],
    ["D", "app-pages", "Appendix D — Pages visited and endpoints"],
    ["E", "app-reading", "Appendix E — How to read this report"],
    ...(r.log?.length ? [["F", "app-log", `Appendix F — Run log (${plural(r.log.length, "entry", "entries")})`]] : []),
    ...(r.map ? [["G", "app-map", "Appendix G — Application map (recon)"]] : []),
  ]
    .map(([no, href, title]) => `<tr><td class="no">${no}</td><td><a href="#${href}">${e(title!)}</a></td></tr>`)
    .join("");

  const logo = gqatLogo();
  const modesList = r.config.modes.map(modeName);
  const modesText = modesList.length > 1 ? `${modesList.slice(0, -1).join(", ")} and ${modesList.at(-1)}` : modesList[0] ?? "no test modes";

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>GQAT by trever.si — Autonomous QA &amp; Security Report: ${e(client)}</title>
<style>
:root{--red:#0b7d4e;--ink:#111318;--muted:#5b6270;--line:#d9dce2;--soft:#f5f6f8}
*{box-sizing:border-box}body{margin:0;font:14.5px/1.55 "Segoe UI",system-ui,-apple-system,Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:#fff}
.wrap{max-width:1000px;margin:0 auto;padding:0 28px 64px}
a{color:#0b57d0}code{background:#eceef2;padding:1px 5px;border-radius:3px;font:12px ui-monospace,"Cascadia Mono",Consolas,monospace;overflow-wrap:anywhere}
.muted,.meta{color:var(--muted)}.meta{font-size:12.5px}
/* cover */
.cover{position:relative;overflow:hidden;min-height:1040px;margin:0 -28px;padding:120px 80px 90px 96px;border-bottom:10px solid var(--ink)}
.cover:before{content:"";position:absolute;left:0;top:0;bottom:0;width:18px;background:var(--red)}
.cover .logo{position:absolute;right:70px;bottom:70px;width:400px;height:400px}
.cover .logo{color:var(--red)}.cover .logo svg{width:100%;height:100%;display:block}
.cover .word{font-size:84px;font-weight:800;letter-spacing:.04em;line-height:1;margin:0}
.cover .by{font-size:24px;font-weight:600;margin:6px 0 28px}.cover .by span{color:var(--red)}
.cover .tagline{font-size:19px;max-width:440px;color:#2b2f38;border-top:3px solid var(--red);padding-top:16px;margin:0 0 64px}
.cover .what{font-size:15px;color:var(--muted);text-transform:uppercase;letter-spacing:.12em;margin:0}
.cover .client{font-size:30px;font-weight:700;margin:6px 0 4px;max-width:520px;overflow-wrap:anywhere}
.cover .date{font-size:15px;color:var(--muted)}
/* headings and sections */
h2{font-size:23px;margin:48px 0 14px;padding-bottom:8px;border-bottom:3px solid var(--ink)}
h2 .n{color:var(--red);font-weight:800;margin-right:8px}
h3{font-size:16.5px;margin:26px 0 10px}
h4{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:14px 0 4px}
.scope{margin:0 0 14px}.none{color:var(--muted);font-style:italic}
/* tables */
table{border-collapse:collapse;width:100%}td,th{padding:7px 9px;text-align:left;vertical-align:top}
table.grid,table.doc,table.toc{border:1px solid var(--line)}
table.grid th,table.doc thead th{background:var(--ink);color:#fff;font-size:12px;letter-spacing:.04em;text-transform:uppercase;font-weight:600}
table.grid td,table.toc td,table.doc td,table.doc tbody th{border-top:1px solid var(--line)}
table.doc tbody th{width:32%;background:var(--soft);font-weight:600}
table.grid tr:nth-child(even) td{background:#fafbfc}
.num{text-align:right}.no{width:3.2em;color:var(--muted);white-space:nowrap;font-weight:600}
.idc{width:6.2em;white-space:nowrap}.sevc{width:7.4em}
.sub{font-size:12px;color:var(--muted);margin-top:2px}
.chip{display:inline-block;font:600 12.5px ui-monospace,Consolas,monospace;background:var(--ink);color:#fff;padding:2px 9px;border-radius:3px}
.classif{color:var(--red);font-weight:700;letter-spacing:.02em}
.fid{white-space:nowrap;font:600 12.5px ui-monospace,Consolas,monospace;color:var(--ink);text-decoration:none;border-bottom:1px dotted var(--muted)}
.obs{font-size:13px;color:#30343c;margin-top:3px}.route{font-size:12px;color:var(--muted);margin-top:4px}
td.url{font-size:12px;color:var(--muted);word-break:break-all}
.grade{display:inline-block;font-size:11px;font-weight:800;letter-spacing:.05em;padding:2px 8px;border-radius:3px;color:#fff;white-space:nowrap}
.g-critical{background:#b00020}.g-major{background:#d4380d}.g-minor{background:#b7791f}.g-info{background:#4a6785}
.status{display:inline-block;font-size:11px;font-weight:800;letter-spacing:.05em;padding:2px 8px;border-radius:3px;white-space:nowrap;border:1.5px solid}
.st-crit{background:#b00020;border-color:#b00020;color:#fff}.st-high{color:#b00020;border-color:#b00020}.st-warn{color:#9a5b00;border-color:#d79a2b}.st-pass{color:#1e7b34;border-color:#4caf6a}.st-none{color:var(--muted);border-color:var(--line)}.st-open{color:#b00020;border-color:#b00020}
/* executive summary */
.callout{border-left:6px solid var(--red);background:var(--soft);padding:14px 20px;margin:18px 0}
.callout .score{font-size:20px;font-weight:700}.callout .score b{color:var(--red);font-size:26px}
.narrative p{margin:0 0 10px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:14px 0 4px}
.card{border:1px solid var(--line);border-top:4px solid;padding:8px 12px}.card .v{font-size:26px;font-weight:800;line-height:1.2}.card .l{font-size:11px;font-weight:800;letter-spacing:.06em}.card .w{font-size:12px;color:var(--muted)}
/* site audit */
ul.ck{list-style:none;margin:0;padding:0;font-size:13px}.ck-issues{color:#b00020}.ck-partial{color:#9a5b00}.ck-not-run{color:var(--muted)}
/* security cards */
article.sec{border:1px solid var(--line);border-top:5px solid var(--red);padding:4px 20px 16px;margin:22px 0}
article.sec h3{margin:14px 0 10px}
table.attr th{width:28%;background:var(--soft);font-size:12.5px;border-top:1px solid var(--line)}table.attr td{border-top:1px solid var(--line);font-size:13.5px}table.attr{border:1px solid var(--line)}
article.sec p{margin:0 0 6px}
pre.poc{background:#15171c;color:#e8eaee;border-left:5px solid var(--red);padding:12px 14px;font:12px/1.5 ui-monospace,"Cascadia Mono",Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:4px 0 8px}
.refs{font-size:12.5px;word-break:break-all;margin:0;padding-left:20px}
.shot{max-width:100%;border:1px solid var(--line);margin-top:10px}
/* roadmap */
ul.actions{margin:0;padding-left:18px}.ids{font-size:12.5px;width:24%}
/* attestation */
.attest p{margin:0 0 10px}table.sign td{height:44px}
/* finding details */
.finding{border:1px solid var(--line);border-left:5px solid;padding:12px 18px;margin:14px 0;overflow-wrap:anywhere}
.finding header{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px}.finding header h3{flex-basis:100%;margin:2px 0 0}
.fcode{font:700 13px ui-monospace,Consolas,monospace}
.blk{margin:8px 0}.blk p{margin:0 0 4px}.blk ol,.blk ul{margin:0;padding-left:22px}.blk h4{margin:0 0 3px}
.blk.plain,.blk.impact,.blk.fix,.blk.ai{padding:7px 12px}.blk.plain{background:#f1f5fb}.blk.impact{background:#fdf3ec}.blk.fix{background:#eef7f0}.blk.ai{background:#f5f3fb}.blk.ai .by{font-size:12px;color:var(--muted)}
.tag{font-size:11.5px;border:1px solid var(--line);padding:1px 7px;border-radius:10px;color:var(--muted);white-space:nowrap}
.tag.ai-confirmed{color:#1b6b34;border-color:#9fd3ad;background:#eef7f0}.tag.ai-likely{color:#7a5200;border-color:#e6c27a;background:#fdf6e6}.tag.ai-doubtful{color:#8a1f1f;border-color:#e3a0a0;background:#fbeeee}
.cstatus{white-space:nowrap;font-weight:600}.st-passed .cstatus{color:#1e7b34}.st-issues .cstatus{color:#b00020}.st-not-run .cstatus{color:var(--muted)}.st-partial .cstatus{color:#9a5b00}
.br-error{color:#b00020;font-weight:600}.br-no-effect{color:#8a5a00;font-weight:600}
.cov{margin:0;padding-left:18px;font-size:12.5px;word-break:break-all;columns:2;column-gap:28px}
pre.log{white-space:pre-wrap;font-size:11.5px;background:var(--soft);padding:10px 12px}
.colophon{margin-top:40px;font-size:12px;color:var(--muted);border-top:1px solid var(--line);padding-top:10px}
@media screen and (max-width:700px){.cards{grid-template-columns:repeat(2,1fr)}.cover{padding:80px 28px 60px 44px}.cover .word{font-size:56px}.cover .logo{opacity:.18}.cov{columns:1}}
@page{size:A4;margin:16mm 13mm 17mm}
@page :first{margin:0}
@media print{body{font-size:11.5px}.wrap{max-width:none;padding:0}.cover{margin:0;height:297mm;min-height:0;padding:44mm 24mm 20mm 30mm;break-after:page}.cover .logo{top:auto;bottom:22mm;right:20mm;width:100mm;height:100mm}
.page{break-before:page}h2{margin-top:0}h2,h3,h4{break-after:avoid}.avoid,.card,article.sec table.attr,pre.poc,.callout{break-inside:avoid}tr{break-inside:avoid}a{color:inherit}.fid{border:0}}
</style></head><body><div class="wrap">

<section class="cover">
<div class="logo">${logo}</div>
<p class="word">GQAT</p>
<p class="by">by <span>trever.si</span></p>
<p class="tagline">Autonomous Quality Assurance, Resilience &amp; Security Intelligence</p>
<p class="what">Autonomous QA &amp; Security Report</p>
<p class="client">${e(client)}</p>
<p class="date">${e(day(r.startedAt))} · ${e(ref)}</p>
</section>

<section class="page" id="control">
<h2>Document Control</h2>
<table class="doc"><thead><tr><th>Document Control</th><th>Specification</th></tr></thead><tbody>
<tr><th>Prepared For</th><td>${e(client)}${r.config.preparedFor?.trim() ? `<div class="sub">Target: ${e(r.config.scope.join(", "))}</div>` : ""}</td></tr>
<tr><th>Prepared By</th><td>GQAT Security Engineering Team — trever.si ( <a href="https://trever.si">https://trever.si</a> )</td></tr>
<tr><th>Report Reference ID</th><td><span class="chip">${e(ref)}</span></td></tr>
<tr><th>Assessment Window</th><td>${e(when(r.startedAt))} – ${e(when(r.endedAt))} (${plural(mins, "minute")})</td></tr>
<tr><th>Delivery Date</th><td>${e(day(r.endedAt))}</td></tr>
<tr><th>Document Version</th><td><span class="chip">v1.0</span> <span class="muted">· GQAT ${e(r.version)} · run ${e(r.id)}</span></td></tr>
<tr><th>Assessment Engine</th><td>${e(brainLabel(r.brain, r.brainModel))} · safety level ${e(r.config.safety)} · ended: ${e(r.stoppedBy)}</td></tr>
<tr><th>Classification</th><td class="classif">STRICTLY CONFIDENTIAL — CLIENT &amp; TREVER.SI EYES ONLY</td></tr>
</tbody></table>
<h3 id="index">Contents</h3>
<table class="toc"><tbody>${toc}</tbody></table>
</section>

<section class="part page" id="sec-01">
<h2><span class="n">01</span> Executive Summary</h2>
<p>GQAT performed an autonomous assessment of <b>${e(r.config.scope.join(", "))}</b> covering ${e(modesText)}. Over ${plural(mins, "minute")} it visited ${plural(r.stats.pages, "page")}, performed ${plural(r.stats.actions, "action")} and exercised ${plural(r.stats.endpoints, "API endpoint")}, and recorded ${plural(total, "distinct finding")}.</p>
<div class="callout"><div class="score">Overall Release Readiness Score: <b>${readiness.score}</b> / 100 (${e(readiness.band)} — ${e(readiness.verdict)})</div>
<p class="muted" style="margin:6px 0 0">${sev.critical ? `${plural(sev.critical, "critical finding")} must be fixed before release. ` : ""}${sev.major ? `${plural(sev.major, "high-severity finding")} should be fixed before release. ` : ""}${!sev.critical && !sev.major ? "No critical or high-severity issues were found in what GQAT could reach. " : ""}The score is calculated from the findings' severities (see Appendix E). It measures what was found, not what was out of reach.</p></div>
<div class="cards">${SEVERITIES.map((s) => `<div class="card" style="border-top-color:${SEV_COLOR[s]}"><div class="v" style="color:${SEV_COLOR[s]}">${sev[s]}</div><div class="l">${GRADE[s]}</div><div class="w">${SEV_WORDS[s].when}</div></div>`).join("")}</div>
<h3>Assessment narrative</h3>
<div class="narrative">${e(r.summary || "No summary was written for this run.")
    .split(/\n{2,}/)
    .map((p) => `<p>${p.replace(/\n/g, "<br>")}</p>`)
    .join("")}</div>
<h3>Multi-Modal Test Execution Summary</h3>
<table class="grid"><thead><tr><th class="no">#</th><th>Test Mode / Scope Covered</th><th>Checks Run</th><th class="num">Issues Found</th><th>Status</th></tr></thead><tbody>${execRows}</tbody></table>
<p class="meta">Coverage: ${plural(r.stats.pages, "page")} · ${plural(r.stats.actions, "action")} · ${plural(r.stats.endpoints, "API endpoint")}${buttons.length ? ` · ${plural(buttons.length, "button")} pressed or checked` : ""} · ${plural(r.coverage.externalLinks.length, "link")} outside scope (not followed) · ${plural(r.coverage.skippedRisky.length, "risky control")} skipped for safety.</p>
</section>

${modeSections}

${auditSection}

${securitySection}

<section class="part page" id="sec-09">
<h2><span class="n">09</span> Prioritized Remediation Roadmap</h2>
<p class="scope">Findings are scheduled by severity. Each phase lists what to fix, the finding IDs, who typically owns the fix and how to verify it.</p>
${roadmapRows ? `<table class="grid"><thead><tr><th>Phase &amp; Window</th><th>Action Items</th><th>Finding IDs</th><th>Owner &amp; Verification</th></tr></thead><tbody>${roadmapRows}</tbody></table>` : '<p class="none">Nothing to remediate: no findings were recorded.</p>'}
</section>

<section class="part attest" id="sec-10">
<h2><span class="n">10</span> Formal Attestation &amp; Sign-Off</h2>
<p>This report records the results of an autonomous assessment of <b>${e(r.config.scope.join(", "))}</b> carried out by GQAT ${e(r.version)} between ${e(when(r.startedAt))} and ${e(when(r.endedAt))}, at the <b>${e(r.config.safety)}</b> safety level. The findings describe the application as observed during that window, within the reach of the selected test modes and time budget. An absence of findings in an area is not a guarantee that no issues exist there.</p>
<p>Security testing was non-destructive: probes stopped at proof that a weakness exists and did not exploit it, guess passwords or overload the service. CVSS v3.1 scores are typical base scores for each weakness class and should be confirmed against the client's environment.${r.config.authorized ? " The client confirmed it owns the target or is authorised to test it." : ""}</p>
<table class="grid sign"><thead><tr><th>Role</th><th>Name</th><th>Signature</th><th>Date</th></tr></thead><tbody>
<tr><td>Assessment performed by<div class="sub">GQAT Security Engineering Team — trever.si</div></td><td>GQAT autonomous engine</td><td class="muted">Electronically generated</td><td>${e(day(r.endedAt))}</td></tr>
<tr><td>Reviewed by<div class="sub">trever.si</div></td><td></td><td></td><td></td></tr>
<tr><td>Accepted by<div class="sub">${e(client)}</div></td><td></td><td></td><td></td></tr>
</tbody></table>
</section>

<section class="page" id="app-checks">
<h2>Appendix A — The ${checks.length} site checks</h2>
<p class="muted">Each check looks at one area of the site. "Passed" means the check ran and found nothing. "Not run" means its test mode was not selected or it could not run (see the note).</p>
<table class="grid"><thead><tr><th class="no">#</th><th>Check</th><th>Status</th><th class="num">Findings</th><th>Note</th></tr></thead><tbody>${checkRows}</tbody></table>
</section>

<section id="app-details">
<h2>Appendix B — Finding details and evidence</h2>
${detailed.length ? `<p class="muted">The full record of every finding in sections 02–07 and the other observations of section 08: what was found, what it means, its impact, how to fix it, the steps to see it and the screenshot. Security findings carry the same detail in their section 08 cards.</p>\n${detailed.map(detailCard).join("\n")}` : `<p class="none">${total ? "All findings are security findings. Their details are in section 08." : "No findings."}</p>`}
</section>

<section class="page" id="app-buttons">
<h2>Appendix C — Button coverage</h2>
${buttonTable}
${r.coverage.skippedRisky.length ? `<h4>Skipped for safety</h4>${list(r.coverage.skippedRisky, "")}` : ""}
</section>

<section id="app-pages">
<h2>Appendix D — Pages visited and endpoints</h2>
<h4>Pages visited (${r.coverage.pages.length})</h4>
${list(r.coverage.pages, "None")}
${r.coverage.externalLinks.length ? `<h4>Links outside the scope (recorded, not followed)</h4>${list(r.coverage.externalLinks, "")}` : ""}
<h4>API endpoints exercised (${r.coverage.endpoints.length})</h4>
${list(r.coverage.endpoints, "None recorded")}
</section>

${r.map ? mapAppendix(r.map, e) : ""}
<section id="app-reading">
<h2>Appendix E — How to read this report</h2>
<p>Every finding has a <b>severity</b>: how urgent it is. The severity is the scanner's estimate. Your team knows the context best.</p>
<table class="grid"><tbody>${sevScale}</tbody></table>
<p><b>Finding IDs.</b> EXP, FNC, UIX, MNK, API and AUD findings belong to sections 02–07. SEC findings to the Security Assessment (section 08), whichever mode found them. IDs link to the full details.</p>
<p><b>Release Readiness Score.</b> 100 minus a deduction for each severity: ${e(scoreRules)}. 90 or more with no critical finding is a Pass, 70–89 a Conditional Pass, 50–69 At Risk and below 50 a Fail.</p>
<p><b>CVSS v3.1.</b> The typical base score of each security weakness class (for example 9.8 for SQL injection), calculated with the official CVSS v3.1 formula. GQAT observes a weakness on one site and cannot know your exposure, so treat it as a starting point and adjust it with your environment. Hardening and informational items are not scored.</p>
<p><b>Check status.</b> ✓ Passed: the check ran and found no problems. ⚠ Issues found: see the findings in that area. ◐ Partly done: the check ran but did not finish (time ran out, or the safety level limited it), so it is not counted as passed. – Not run: the check's test mode was not selected, or it could not run.</p>
<p class="muted">Some probes (TRACE, form payloads) run only at the Standard or Full safety level. The browser check imitates other browsers' identity (user agent) in Chrome: it finds browser-specific server behaviour, not differences in how each browser draws pages. If the site is behind a web application firewall (WAF), it may have blocked some security checks, so their results are incomplete. For a full assessment, allowlist the scan on a site you own or are authorised to test.</p>
</section>

${r.log?.length ? `<section id="app-log"><h2>Appendix F — Run log</h2>\n<p class="muted">What GQAT did, in order: what it tested, and what it skipped or could not finish, and why.</p>\n<pre class="log">${e(r.log.join("\n"))}</pre></section>` : ""}

<p class="colophon">Generated by GQAT ${e(r.version)} · ${e(ref)} · Test accounts: ${r.config.accounts.map((a) => e(`${a.role} (${a.username})`)).join(", ") || "none"}. Passwords are never stored in reports.</p>
</div></body></html>`;
}

// ---------- Appendix G: the application map ----------

const MAP_STATUS: Record<SurfaceStatus, string> = {
  live: "Live",
  "needs-sign-in": "Behind sign-in",
  forbidden: "Forbidden",
  "not-found": "Not found",
  error: "Broken",
  redirect: "Redirects",
  unchecked: "Unchecked",
  skipped: "Skipped (risky)",
};
const MAP_SOURCE: Record<SurfaceSource, string> = { link: "linked", sitemap: "sitemap", robots: "robots.txt", script: "JavaScript", "common-path": "common path", openapi: "API description", network: "seen in use", form: "form" };

/** What recon found before testing: every page with how it answers and where it was found, endpoints, forms. */
function mapAppendix(m: SurfaceMap, e: (s: string) => string): string {
  const c = m.counts;
  const pageRows = m.pages
    .map(
      (p) =>
        `<tr><td>${e(p.url)}${p.title ? `<div class="sub">${e(p.title)}</div>` : ""}</td><td>${e(MAP_STATUS[p.status])}${p.httpStatus ? ` (${p.httpStatus})` : ""}${p.status === "live" && !p.linked ? " · <b>hidden</b>" : ""}${p.anonymous && p.anonymous !== p.status ? `<div class="sub">Signed out: ${e(MAP_STATUS[p.anonymous])}</div>` : ""}</td><td>${e(p.sources.map((x) => MAP_SOURCE[x]).join(", "))}</td></tr>`,
    )
    .join("");
  const endpointRows = m.endpoints.map((x) => `<tr><td>${e(x.method)}</td><td>${e(x.url)}</td><td>${x.status ? e(MAP_STATUS[x.status]) + (x.httpStatus ? ` (${x.httpStatus})` : "") : "Seen in use"}</td><td>${e(x.sources.map((s) => MAP_SOURCE[s]).join(", "))}</td></tr>`).join("");
  const formRows = m.forms.map((f) => `<tr><td>${e(f.method)}</td><td>${e(f.action)}<div class="sub">on ${e(f.page)}</div></td><td>${e(f.fields.join(", ") || "no named fields")}</td></tr>`).join("");
  return `<section id="app-map">
<h2>Appendix G — Application map (recon)</h2>
<p>Before testing, GQAT mapped the application in ${m.seconds} s${m.signedIn ? ", signed in with the first test account" : ""}, using read-only requests: links in every page's HTML, robots.txt, sitemaps, routes and endpoints named in the application's JavaScript, API descriptions and a short list of common hidden paths. Each page was then checked with one GET request. The test modes started from this map, hidden pages first.</p>
<p><b>${c.live}</b> live pages (<b>${c.hidden}</b> hidden: live, but nothing links to them) · <b>${c.needsSignIn}</b> behind sign-in · <b>${c.forbidden}</b> forbidden · <b>${c.broken}</b> broken · <b>${c.endpoints}</b> API endpoints · <b>${c.forms}</b> forms · ${c.notFound} candidates not found.</p>
${m.tech.length ? `<p><b>Technology seen:</b> ${e(m.tech.join(" · "))}</p>` : ""}
${m.notes.length ? `<ul>${m.notes.map((n) => `<li>${e(n)}</li>`).join("")}</ul>` : ""}
<h4>Pages (${m.pages.length})</h4>
<table class="grid"><thead><tr><th>Page</th><th>Status</th><th>Found through</th></tr></thead><tbody>${pageRows || '<tr><td colspan="3">None</td></tr>'}</tbody></table>
${m.endpoints.length ? `<h4>API endpoints (${m.endpoints.length})</h4><table class="grid"><thead><tr><th>Method</th><th>URL</th><th>Status</th><th>Found through</th></tr></thead><tbody>${endpointRows}</tbody></table><p class="muted">Only GET requests were sent. Other methods are listed as found, never called by recon.</p>` : ""}
${m.templates.length ? `<h4>Routes with parameters (${m.templates.length}, listed, not requested)</h4><p>${e(m.templates.join(" · "))}</p>` : ""}
${m.forms.length ? `<h4>Forms (${m.forms.length})</h4><table class="grid"><thead><tr><th>Method</th><th>Action</th><th>Fields</th></tr></thead><tbody>${formRows}</tbody></table>` : ""}
</section>
`;
}
