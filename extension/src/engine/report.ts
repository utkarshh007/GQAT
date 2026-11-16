// Report building: statistics, a local executive summary (used offline or when the service is unavailable), the
// self-contained HTML report and its download name. Pure, unit tested.
import type { Category, CheckResult, Finding, Mode, RunRecord, RunStats, Severity } from "../shared/types.ts";
import { spiderNetraLogo } from "../shared/logo.ts";
import { ALL_MODES, SEVERITIES } from "../shared/types.ts";
import { parseScopeEntry } from "./scope.ts";
import { buildChecks, CATEGORY_DESCRIPTIONS, CATEGORY_GROUPS, CATEGORY_NAMES, CATEGORY_ORDER, categoryOf, CHECKS_BY_MODE, enrichFinding } from "./knowledge.ts";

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
const SECURITY_CATEGORIES = new Set<Category>(["vapt", "https-headers"]);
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
    return `SpiderNetra tested ${where} for ${plural(mins, "minute")}, visiting ${plural(stats.pages, "page")} and performing ${stats.actions} actions. No defects were found in the areas it could reach.${checkLine} Coverage is limited to what was reachable within the time budget and safety level.`;
  }
  const bySev = (a: Finding, b: Finding) => SEV_RANK[a.severity] - SEV_RANK[b.severity];
  const security = findings.filter(isSecurityFinding).sort(bySev);
  const secSevere = security.filter((f) => f.severity === "critical" || f.severity === "major");
  const securityLine = security.length
    ? ` Security first: ${plural(security.length, "security issue")} ${security.length === 1 ? "was" : "were"} found (${secSevere.length} critical or major)${secSevere.length ? `, most importantly: ${secSevere.slice(0, 3).map((f) => f.title).join("; ")}` : ""}.`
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
  const top = worst.length ? ` ${security.length ? "Other important issues" : "The most important"}: ${worst.map((f) => f.title).join("; ")}.` : "";
  // Paragraphs (blank lines): the verdict, then security, then everything else.
  const rest = `${top}${checkLine} Findings by area: ${areas}.`.trim();
  return [`SpiderNetra tested ${where} for ${plural(mins, "minute")}, visiting ${stats.pages} pages, performing ${stats.actions} actions and exercising ${stats.endpoints} API endpoints. It found ${findings.length} distinct issues (${s.critical} critical, ${s.major} major, ${s.minor} minor, ${s.info} informational); ${lead}.`, securityLine.trim(), rest].filter(Boolean).join("\n\n");
}

/**
 * The download name for a report, without extension: the tested site and the run's local date, e.g.
 * "shop.example.com-2026-11-16" ("localhost-3000-2026-11-16" keeps the port). Only characters every file system accepts.
 */
export function reportFileName(rec: Pick<RunRecord, "config" | "startedAt" | "coverage">): string {
  const entry = parseScopeEntry(rec.config.scope[0] ?? rec.coverage.pages[0] ?? "");
  const site = entry ? `${entry.host.replace(/^www\./, "")}${entry.port ? "-" + entry.port : ""}` : "";
  const safe = site.replace(/[^a-z0-9.-]+/g, "-").replace(/^[.-]+|[.-]+$/g, "").slice(0, 80) || "spidernetra-report";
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

const SEV_COLOR: Record<Severity, string> = { critical: "#b00020", major: "#c43c00", minor: "#8a5a00", info: "#46607a" };
const SEV_WORDS: Record<Severity, { label: string; when: string; meaning: string }> = {
  critical: { label: "Critical", when: "Fix now", meaning: "Something is broken or unsafe in a way that can hurt users or the business today: a crash, exposed data, a security hole. Do not release until it is fixed." },
  major: { label: "Major", when: "Fix before release", meaning: "A feature does not work properly or a real security weakness exists. Most users of that feature will notice." },
  minor: { label: "Minor", when: "Fix soon", meaning: "A small problem: cosmetic, a usability annoyance or a hardening improvement. Plan it into normal work." },
  info: { label: "Info", when: "Good to know", meaning: "Not a defect on its own, but worth reviewing: a missing best practice or something to keep an eye on." },
};
const STATUS_TEXT: Record<CheckResult["status"], string> = { passed: "✓ Passed", issues: "⚠ Issues found", partial: "◐ Partly done", "not-run": "– Not run" };
const BUTTON_RESULT: Record<string, string> = { worked: "Worked", "no-effect": "Nothing happened", error: "Error", "skipped-risky": "Skipped for safety", disabled: "Disabled (not judged)" };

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

/** The downloadable report: one self-contained HTML file (inline CSS, screenshots as data URLs, no scripts needed). */
export function buildHtmlReport(r: RunRecord): string {
  const e = escapeHtml;
  const { findings, groups } = orderedFindings(r);
  const checks = checksOf(r);
  const sev = countBy<Severity>(findings, SEVERITIES, (f) => f.severity);
  const total = findings.length;
  const mins = (r.stats.durationSeconds / 60).toFixed(1);
  const buttons = r.coverage.buttons ?? [];
  const fid = (i: number) => `f-${i + 1}`;
  const catName = (c: Category) => CATEGORY_NAMES[c] ?? c;
  const badge = (s: Severity) => `<span class="sev" style="background:${SEV_COLOR[s]}">${SEV_WORDS[s].label}</span>`;
  const sevMix = (fs: Finding[]) =>
    SEVERITIES.filter((s) => fs.some((f) => f.severity === s))
      .map((s) => `<span class="mix" style="border-color:${SEV_COLOR[s]};color:${SEV_COLOR[s]}">${fs.filter((f) => f.severity === s).length} ${s}</span>`)
      .join(" ");
  const pageLink = (u: string) => (/^https?:\/\//i.test(u) ? `<a href="${e(u)}">${e(u)}</a>` : e(u || "–"));
  const list = (items: string[], empty: string) => (items.length ? `<ul class="cov">${items.map((i) => `<li>${e(i)}</li>`).join("")}</ul>` : `<p class="muted">${empty}</p>`);

  // Categories that have findings, grouped and numbered in reading order: 4.<group>.<category>.
  const byCat = new Map<Category, { f: Enriched; n: number }[]>();
  findings.forEach((f, n) => byCat.set(f.category, [...(byCat.get(f.category) ?? []), { f, n }]));
  const cats = groups.flatMap((g) => g.cats);
  const groupNo = new Map(groups.map((g, i) => [g.id, `4.${i + 1}`]));
  const catNo = new Map(groups.flatMap((g, i) => g.cats.map((c, j) => [c, `4.${i + 1}.${j + 1}`] as const)));
  const groupFindings = (g: CatGroup) => g.cats.flatMap((c) => byCat.get(c)!.map((x) => x.f));

  // ---- Index
  const passed = checks.filter((c) => c.status === "passed").length;
  const withIssues = checks.filter((c) => c.status === "issues").length;
  const notRun = checks.filter((c) => c.status === "not-run").length;
  const partly = checks.filter((c) => c.status === "partial").length;
  const tocRow = (no: string, href: string, title: string, about: string, sub = false, sub2 = false) =>
    `<tr${sub2 ? ' class="sub sub2"' : sub ? ' class="sub"' : ""}><td class="no">${no}</td><td><a href="#${href}">${e(title)}</a></td><td>${about}</td></tr>`;
  const toc = [
    tocRow("1", "summary", "Executive summary", "The overall picture in plain language"),
    tocRow("2", "glance", "Results at a glance", `${plural(total, "finding")}: ${SEVERITIES.map((s) => `${sev[s]} ${s}`).join(", ")}`),
    tocRow("3", "checks", `The ${checks.length} checks`, `${passed} passed, ${withIssues} with issues, ${partly ? `${partly} partly done, ` : ""}${notRun} not run`),
    tocRow("4", "findings", "Findings by category", total ? `${plural(total, "finding")} in ${plural(cats.length, "category", "categories")}` : "No findings"),
    ...groups.flatMap((g) => {
      const gf = groupFindings(g);
      const first = byCat.get(g.cats[0]!)![0]!.n + 1;
      const range = gf.length > 1 ? `findings ${first}–${first + gf.length - 1}` : `finding ${first}`;
      return [
        tocRow(groupNo.get(g.id)!, `grp-${e(g.id)}`, g.name, `${gf.length} · ${sevMix(gf)} <span class="muted">· ${range}</span>`, true),
        ...g.cats.map((c) => tocRow(catNo.get(c)!, `cat-${e(c)}`, catName(c), `${byCat.get(c)!.length} · ${sevMix(byCat.get(c)!.map((x) => x.f))}`, true, true)),
      ];
    }),
    tocRow("5", "appendices", "Appendices", "Coverage details and how to read this report"),
    tocRow("A", "app-buttons", "Button coverage", buttons.length ? `${plural(buttons.length, "button")} pressed or skipped` : `${plural(r.coverage.skippedRisky.length, "control")} skipped for safety`, true),
    tocRow("B", "app-pages", "Pages visited", plural(r.coverage.pages.length, "page"), true),
    tocRow("C", "app-endpoints", "Endpoints", plural(r.coverage.endpoints.length, "API endpoint"), true),
    tocRow("D", "app-reading", "How to read this report", "Severity scale and check statuses", true),
    ...(r.log?.length ? [tocRow("E", "app-log", "Run log", plural(r.log.length, "entry", "entries"), true)] : []),
  ].join("");
  const findingsIndex = findings
    .map((f, i) => `<tr><td class="no"><a href="#${fid(i)}">${i + 1}</a></td><td>${badge(f.severity)}</td><td><a href="#${fid(i)}">${e(f.title)}</a></td><td>${e(catName(f.category))}</td><td class="url">${e(f.url)}</td></tr>`)
    .join("");

  // ---- 2. At a glance
  const sevCards = SEVERITIES.map((s) => `<div class="card" style="border-top-color:${SEV_COLOR[s]}"><div class="n" style="color:${SEV_COLOR[s]}">${sev[s]}</div><div class="l">${SEV_WORDS[s].label}</div><div class="w">${SEV_WORDS[s].when}</div></div>`).join("");
  const modeRows = r.config.modes.map((m) => `<tr><td>${e(modeName(m))}</td><td class="num">${r.stats.byMode[m] ?? 0}</td></tr>`).join("");

  // ---- 3. Checks
  const checkRows = checks
    .map((c, i) => {
      const n = c.findings > 0 && byCat.has(c.id) ? `<a href="#cat-${e(c.id)}">${c.findings}</a>` : String(c.findings);
      return `<tr class="st-${e(String(c.status))}"><td class="no">${i + 1}</td><td>${e(c.name)}</td><td class="status">${STATUS_TEXT[c.status] ?? e(String(c.status))}</td><td class="num">${n}</td><td>${e(c.note ?? "")}</td></tr>`;
    })
    .join("");

  // ---- 4. Findings
  const block = (label: string, body: string, cls = "") => `<div class="blk${cls ? " " + cls : ""}"><h4>${label}</h4>${body}</div>`;
  const card = (f: Enriched, i: number) => {
    const refs = (f.references ?? []).map((u) => (/^https:\/\//i.test(u) ? `<li><a href="${e(u)}">${e(u)}</a></li>` : `<li>${e(u)}</li>`)).join("");
    const shot = f.screenshot && /^data:image\/(png|jpe?g|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(f.screenshot) ? `<img class="shot" alt="Screenshot of ${e(f.title)}" src="${f.screenshot}">` : "";
    return `<article class="finding" id="${fid(i)}" style="border-left-color:${SEV_COLOR[f.severity]}">
  <header>${badge(f.severity)}<span class="tag">${e(catName(f.category))}</span><span class="tag">${e(modeName(f.mode))}</span><h3>${i + 1}. ${e(f.title)}</h3></header>
  ${block("What we found", `<p>${richText(f.detail || f.title)}</p><p class="meta">Page: ${pageLink(f.url)} · Found ${e(new Date(f.at).toLocaleString())} · Kind: <code>${e(f.kind)}</code></p>`)}
  ${block("What this means", `<p>${richText(f.explanation ?? "")}</p>`, "plain")}
  ${block("Impact", `<p>${richText(f.impact ?? "")}</p>`, "impact")}
  ${block("How to fix", `<p>${richText(f.remediation ?? "")}</p>`, "fix")}
  ${block("Steps to reproduce", f.steps.length ? `<ol>${f.steps.map((s) => `<li>${e(s)}</li>`).join("")}</ol>` : '<p class="muted">No steps recorded.</p>')}
  ${refs ? block("References", `<ul class="refs">${refs}</ul>`) : ""}
  ${shot}
  <p class="back"><a href="#index">Back to index</a></p>
</article>`;
  };
  const catSections = groups
    .map((g) => {
      const sections = g.cats.map((c) => {
        const items = byCat.get(c)!;
        return `<section class="cat" id="cat-${e(c)}"><h3 class="sub">${catNo.get(c)} ${e(catName(c))} <span class="muted">(${items.length})</span></h3>
<p class="catd">${e(CATEGORY_DESCRIPTIONS[c] ?? "")}</p>
${items.map(({ f, n }) => card(f, n)).join("\n")}</section>`;
      });
      return `<section class="grp" id="grp-${e(g.id)}"><h2 class="grp-h">${groupNo.get(g.id)} ${e(g.name)} <span class="muted">(${groupFindings(g).length})</span></h2>
${sections.join("\n")}</section>`;
    })
    .join("\n");

  // ---- 5. Appendices
  const buttonTable = buttons.length
    ? `<table><thead><tr><th>Page</th><th>Button</th><th>Result</th></tr></thead><tbody>${buttons
        .map((b) => `<tr><td class="url">${e(b.page)}</td><td>${e(b.label || "(no label)")}</td><td class="br-${e(b.result)}">${e(BUTTON_RESULT[b.result] ?? b.result)}</td></tr>`)
        .join("")}</tbody></table>`
    : '<p class="muted">Button-by-button results were not recorded for this run.</p>';
  const sevScale = SEVERITIES.map((s) => `<tr><td>${badge(s)}</td><td><b>${SEV_WORDS[s].when}.</b> ${e(SEV_WORDS[s].meaning)}</td></tr>`).join("");

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SpiderNetra report: ${e(r.config.scope.join(", "))}</title>
<style>
:root{--red:#e10600;--ink:#16181d;--muted:#5b6270;--line:#e3e5ea;--bg:#fff;--soft:#f6f7f9}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg)}
.wrap{max-width:1000px;margin:0 auto;padding:32px 20px 64px}
.brand{display:flex;align-items:center;gap:10px;border-bottom:3px solid var(--red);padding-bottom:14px;margin-bottom:24px}
.brand b{font-size:20px}.brand span{color:var(--muted)}
h1{font-size:26px;margin:0 0 4px;overflow-wrap:anywhere}
h2{font-size:21px;margin:44px 0 12px;border-bottom:2px solid var(--ink);padding-bottom:6px}
h3{font-size:16px;margin:0;overflow-wrap:anywhere}
h3.sub{font-size:17px;margin:30px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
h4{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:0 0 3px}
.muted,.meta{color:var(--muted)}.meta{font-size:13px}
.summary{background:var(--soft);border-left:4px solid var(--red);padding:6px 18px;border-radius:4px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}
.card{border:1px solid var(--line);border-top:4px solid;border-radius:8px;padding:10px 14px}.card .n{font-size:28px;font-weight:700;line-height:1.2}.card .l{font-weight:600}.card .w{color:var(--muted);font-size:13px}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}th{font-size:13px;color:var(--muted);font-weight:600}
.num{text-align:right}.no{width:3.2em;color:var(--muted);white-space:nowrap}
table.toc tr:not(.sub) td{font-weight:600;background:var(--soft)}table.toc tr.sub td:nth-child(2){padding-left:24px}table.toc tr.sub:not(.sub2) td{font-weight:600}table.toc tr.sub2 td:nth-child(2){padding-left:44px}table.toc tr.sub2 td.no{padding-left:20px}.grp-h{font-size:18px;margin:28px 0 6px;padding-bottom:6px;border-bottom:2px solid var(--line)}
td.url{font-size:12.5px;color:var(--muted);word-break:break-all}
.status{white-space:nowrap;font-weight:600}.st-passed .status{color:#1e7b34}.st-issues .status{color:#b00020}.st-not-run .status{color:var(--muted)}.st-partial .status{color:#9a5b00}
.br-error{color:#b00020;font-weight:600}.br-no-effect{color:#8a5a00;font-weight:600}
.mix{display:inline-block;font-size:12px;border:1px solid;border-radius:10px;padding:0 7px;margin:1px 0;font-weight:600;background:#fff}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:24px}
.cov{max-height:320px;overflow:auto;margin:0;padding-left:18px;font-size:13px;word-break:break-all}
.catd{color:var(--muted);margin:0 0 10px}
.finding{border:1px solid var(--line);border-left:5px solid;border-radius:8px;padding:14px 18px;margin:14px 0;overflow-wrap:anywhere}
.finding header{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.finding header h3{flex-basis:100%}
.blk{margin:10px 0}.blk p{margin:0 0 4px}.blk ol,.blk ul{margin:0;padding-left:22px}
.blk.plain,.blk.impact,.blk.fix{border-radius:6px;padding:8px 12px}
.blk.plain{background:#f1f5fb}.blk.impact{background:#fdf3ec}.blk.fix{background:#eef7f0}
.refs{font-size:13px;word-break:break-all}
.sev{color:#fff;font-size:12px;font-weight:700;text-transform:uppercase;padding:2px 9px;border-radius:10px;white-space:nowrap}
.tag{font-size:12px;border:1px solid var(--line);padding:1px 8px;border-radius:10px;color:var(--muted)}
.shot{max-width:100%;border:1px solid var(--line);border-radius:6px;margin-top:10px}
.back{font-size:12.5px;margin:8px 0 0;text-align:right}
code{background:#e8eaef;padding:1px 5px;border-radius:4px;font:12.5px ui-monospace,"Cascadia Mono",Consolas,monospace;overflow-wrap:anywhere}
a{color:#0b57d0}
@media (max-width:640px){.cards{grid-template-columns:repeat(2,1fr)}.grid2{grid-template-columns:1fr}table.findex td:nth-child(5),table.findex th:nth-child(5){display:none}}
@media print{body{font-size:12px}.wrap{max-width:none;padding:0}.cov{max-height:none;overflow:visible}.finding,.card,tr{break-inside:avoid}h2,h3{break-after:avoid}#findings,#appendices{break-before:page}a{color:inherit}.back{display:none}}
</style></head><body><div class="wrap">
<div class="brand">${spiderNetraLogo({ idPrefix: "rp" }).replace("<svg ", '<svg width="40" height="40" ')}<b>SpiderNetra</b><span>QA and security report</span></div>
<h1>${e(r.config.scope.join(", "))}</h1>
<p class="muted">Run ${e(r.id)} · ${e(new Date(r.startedAt).toLocaleString())} – ${e(new Date(r.endedAt).toLocaleString())} (${mins} min) · modes: ${e(r.config.modes.map(modeName).join(", "))} · safety level <b>${e(r.config.safety)}</b> · brain: ${r.brain === "netras" ? "Netras service" : "built-in rules (offline)"} · seed ${e(String(r.config.seed))} · ended: ${e(r.stoppedBy)}</p>

<section id="index">
<h2>Index</h2>
<table class="toc"><thead><tr><th>Section</th><th>Title</th><th>What is in it</th></tr></thead><tbody>${toc}</tbody></table>
<h3 class="sub" id="findings-index">Findings index</h3>
${total ? `<table class="findex"><thead><tr><th>#</th><th>Severity</th><th>Finding</th><th>Category</th><th>Page</th></tr></thead><tbody>${findingsIndex}</tbody></table>` : '<p class="muted">No findings.</p>'}
</section>

<section id="summary">
<h2>1. Executive summary</h2>
<div class="summary">${e(r.summary || "No summary was written for this run.")
    .split(/\n{2,}/)
    .map((p) => `<p>${p.replace(/\n/g, "<br>")}</p>`)
    .join("")}</div>
</section>

<section id="glance">
<h2>2. Results at a glance</h2>
<div class="cards">${sevCards}</div>
<div class="grid2">
<div><h3 class="sub">Findings by test mode</h3><table><tbody>${modeRows}<tr><th>Total</th><th class="num">${total}</th></tr></tbody></table></div>
<div><h3 class="sub">Coverage</h3><table><tbody>
<tr><td>Pages visited</td><td class="num">${r.stats.pages}</td></tr>
<tr><td>Actions performed</td><td class="num">${r.stats.actions}</td></tr>
<tr><td>API endpoints exercised</td><td class="num">${r.stats.endpoints}</td></tr>
${buttons.length ? `<tr><td>Buttons pressed or checked</td><td class="num">${buttons.length}</td></tr>` : ""}
<tr><td>Links outside scope (not followed)</td><td class="num">${r.coverage.externalLinks.length}</td></tr>
<tr><td>Risky controls skipped</td><td class="num">${r.coverage.skippedRisky.length}</td></tr>
</tbody></table></div></div>
</section>

<section id="checks">
<h2>3. The ${checks.length} checks</h2>
<p class="muted">Each check looks at one area of the site. "Passed" means the check ran and found nothing; "Not run" means its test mode was not selected or it could not run (see the note).</p>
<table><thead><tr><th>#</th><th>Check</th><th>Status</th><th class="num">Findings</th><th>Note</th></tr></thead><tbody>${checkRows}</tbody></table>
</section>

<section id="findings">
<h2>4. Findings by category (${total})</h2>
${total ? `<p class="muted">Each finding says what we found, what it means in plain language, its impact and how to fix it.</p>\n${catSections}` : '<p class="muted">No findings.</p>'}
</section>

<section id="appendices">
<h2>5. Appendices</h2>
<h3 class="sub" id="app-buttons">A. Button coverage</h3>
${buttonTable}
${r.coverage.skippedRisky.length ? `<h4 style="margin-top:12px">Skipped for safety</h4>${list(r.coverage.skippedRisky, "")}` : ""}
<h3 class="sub" id="app-pages">B. Pages visited</h3>
${list(r.coverage.pages, "None")}
${r.coverage.externalLinks.length ? `<h4 style="margin-top:12px">Links outside the scope (recorded, not followed)</h4>${list(r.coverage.externalLinks, "")}` : ""}
<h3 class="sub" id="app-endpoints">C. Endpoints</h3>
${list(r.coverage.endpoints, "None recorded")}
<h3 class="sub" id="app-reading">D. How to read this report</h3>
<p>Every finding has a <b>severity</b>: how urgent it is. The severity is the spider's estimate; your team knows the context best.</p>
<table><tbody>${sevScale}</tbody></table>
<p><b>Check status.</b> ✓ Passed: the check ran and found no problems. ⚠ Issues found: see the findings in that category. ◐ Partly done: the check ran but did not finish (time ran out, or the safety level limited it), so it is not counted as passed; its note says what was left out. – Not run: the check's test mode was not selected, or it could not run.</p>
<p><b>Each finding</b> says what we found (with the page), what this means in everyday words, the impact if it is not fixed, how to fix it (for the developer), the steps to see it yourself, and references for further reading.</p>
<p class="muted">Security checks are safe probes: they stop at proof that a weakness exists and never exploit it, guess passwords or overload the site. Some probes (TRACE, form payloads) run only at the Standard or Full safety level. The browser check imitates other browsers' identity (user agent) in Chrome: it finds browser-specific server behaviour, not differences in how each browser draws pages. A clean result means no problems were found in what the spider could reach within the time budget and safety level, not that none exist.</p>
<p class="muted"><b>Note:</b> if the site is behind a web application firewall (WAF), it may have blocked some security checks, so their results are incomplete. For a full security assessment, disable the WAF for the test, or allowlist the scan, on a site you own or are authorised to test.</p>
${r.log?.length ? `<h3 class="sub" id="app-log">E. Run log</h3>\n<p class="muted">What the spider did, in order: what it tested, and what it skipped or could not finish, and why.</p>\n<pre style="white-space:pre-wrap;font-size:12px;max-height:600px;overflow:auto">${e(r.log.join("\n"))}</pre>` : ""}
</section>

<p class="meta" style="margin-top:40px">Generated by SpiderNetra ${e(r.version)}. Test accounts: ${r.config.accounts.map((a) => e(`${a.role} (${a.username})`)).join(", ") || "none"}. Passwords are never stored in reports.</p>
</div></body></html>`;
}

