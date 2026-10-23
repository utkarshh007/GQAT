// Report building: statistics, a local executive summary (used offline or when the service is unavailable), the
// self-contained HTML report and the JSON export. Pure, unit tested.
import type { Finding, Mode, RunRecord, RunStats, Severity } from "../shared/types.ts";
import { ALL_MODES, SEVERITIES } from "../shared/types.ts";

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

const MODE_NAMES: Record<Mode, string> = { explore: "Exploratory QA", functional: "Functional", ui: "UI/UX", monkey: "Monkey", api: "Component + API" };

export function modeName(m: Mode): string {
  return MODE_NAMES[m];
}

/** A plain-language executive summary, written without the AI service. */
export function localSummary(findings: Finding[], stats: RunStats, scope: string[]): string {
  const s = stats.bySeverity;
  const where = scope.join(", ") || "the application";
  const mins = Math.max(1, Math.round(stats.durationSeconds / 60));
  if (!findings.length) {
    return `Netras Spider tested ${where} for ${mins} minute${mins === 1 ? "" : "s"}, visiting ${stats.pages} page${stats.pages === 1 ? "" : "s"} and performing ${stats.actions} actions. No defects were found in the areas it could reach. Coverage is limited to what was reachable within the time budget and safety level.`;
  }
  const worst = findings.filter((f) => f.severity === "critical" || f.severity === "major").slice(0, 3);
  const lead =
    s.critical > 0
      ? `${s.critical} critical issue${s.critical === 1 ? "" : "s"} need${s.critical === 1 ? "s" : ""} attention before release`
      : s.major > 0
        ? `no critical issues were found, but ${s.major} major issue${s.major === 1 ? "" : "s"} should be fixed`
        : "only minor and informational issues were found";
  const areas = (Object.entries(stats.byMode) as [Mode, number][])
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1])
    .map(([m, n]) => `${MODE_NAMES[m]} (${n})`)
    .join(", ");
  const top = worst.length ? ` The most important: ${worst.map((f) => f.title).join("; ")}.` : "";
  return `Netras Spider tested ${where} for ${mins} minute${mins === 1 ? "" : "s"}, visiting ${stats.pages} pages, performing ${stats.actions} actions and exercising ${stats.endpoints} API endpoints. It found ${findings.length} distinct issues (${s.critical} critical, ${s.major} major, ${s.minor} minor, ${s.info} informational); ${lead}.${top} Findings by area: ${areas}.`;
}

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

const SEV_COLOR: Record<Severity, string> = { critical: "#b00020", major: "#e10600", minor: "#b26a00", info: "#46607a" };

/** The downloadable report: one self-contained HTML file (inline CSS, screenshots as data URLs, no scripts needed). */
export function buildHtmlReport(r: RunRecord): string {
  const e = escapeHtml;
  const sev = r.stats.bySeverity;
  const total = r.findings.length;
  const mins = (r.stats.durationSeconds / 60).toFixed(1);
  const sevCards = SEVERITIES.map((s) => `<div class="card"><div class="n" style="color:${SEV_COLOR[s]}">${sev[s]}</div><div class="l">${s}</div></div>`).join("");
  const modeRows = r.config.modes.map((m) => `<tr><td>${e(MODE_NAMES[m])}</td><td class="num">${r.stats.byMode[m] ?? 0}</td></tr>`).join("");
  const list = (items: string[], empty: string) => (items.length ? `<ul class="cov">${items.map((i) => `<li>${e(i)}</li>`).join("")}</ul>` : `<p class="muted">${empty}</p>`);
  const findings = r.findings
    .map(
      (f, i) => `
<article class="finding" id="f${i + 1}">
  <header><span class="sev" style="background:${SEV_COLOR[f.severity]}">${e(f.severity)}</span><span class="mode">${e(MODE_NAMES[f.mode])}</span><h3>${i + 1}. ${e(f.title)}</h3></header>
  <p>${e(f.detail)}</p>
  <p class="meta">Page: <a href="${e(f.url)}">${e(f.url)}</a> · Kind: <code>${e(f.kind)}</code> · Found ${e(new Date(f.at).toLocaleString())}</p>
  <h4>Steps to reproduce</h4>
  <ol>${f.steps.map((s) => `<li>${e(s)}</li>`).join("")}</ol>
  ${f.screenshot && f.screenshot.startsWith("data:image/") ? `<img class="shot" alt="Screenshot of ${e(f.title)}" src="${f.screenshot}">` : ""}
</article>`,
    )
    .join("\n");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Netras Spider report: ${e(r.config.scope.join(", "))}</title>
<style>
:root{--red:#e10600;--ink:#16181d;--muted:#5b6270;--line:#e3e5ea;--bg:#fff;--soft:#f6f7f9}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg)}
.wrap{max-width:980px;margin:0 auto;padding:32px 20px 64px}
.brand{display:flex;align-items:center;gap:10px;border-bottom:3px solid var(--red);padding-bottom:14px;margin-bottom:24px}
.brand b{font-size:20px}.brand span{color:var(--muted)}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{font-size:16px;margin:0;overflow-wrap:anywhere}h4{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:14px 0 4px}
.muted,.meta{color:var(--muted)}.meta{font-size:13px}
.summary{background:var(--soft);border-left:4px solid var(--red);padding:14px 18px;border-radius:4px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}
.card{border:1px solid var(--line);border-radius:8px;padding:12px 14px}.card .n{font-size:28px;font-weight:700}.card .l{color:var(--muted);text-transform:capitalize}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left}.num{text-align:right}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:24px}
.cov{max-height:260px;overflow:auto;margin:0;padding-left:18px;font-size:13px;word-break:break-all}
.finding{border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin:14px 0;break-inside:avoid;overflow-wrap:anywhere}
.finding header{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.sev{color:#fff;font-size:12px;font-weight:700;text-transform:uppercase;padding:2px 8px;border-radius:10px}
.mode{font-size:12px;border:1px solid var(--line);padding:1px 8px;border-radius:10px;color:var(--muted)}
.shot{max-width:100%;border:1px solid var(--line);border-radius:6px;margin-top:10px}
code{background:var(--soft);padding:1px 5px;border-radius:4px;font-size:12px}
a{color:#0b57d0}
@media (max-width:640px){.cards{grid-template-columns:repeat(2,1fr)}.grid2{grid-template-columns:1fr}}
@media print{.finding{page-break-inside:avoid}}
</style></head><body><div class="wrap">
<div class="brand"><svg width="28" height="28" viewBox="0 0 64 64" aria-hidden="true"><g stroke="#e10600" stroke-width="4" fill="none" stroke-linecap="round"><path d="M24 30 10 18 4 22M24 34 8 32 2 38M26 38 12 48 8 58M40 30 54 18 60 22M40 34 56 32 62 38M38 38 52 48 56 58"/></g><circle cx="32" cy="24" r="7" fill="#e10600"/><ellipse cx="32" cy="40" rx="11" ry="13" fill="#e10600"/></svg><b>Netras Spider</b><span>QA report</span></div>
<h1>${e(r.config.scope.join(", "))}</h1>
<p class="muted">Run ${e(r.id)} · ${e(new Date(r.startedAt).toLocaleString())} – ${e(new Date(r.endedAt).toLocaleString())} (${mins} min) · safety level <b>${e(r.config.safety)}</b> · brain: ${r.brain === "netras" ? "Netras service" : "built-in rules (offline)"} · seed ${r.config.seed} · ended: ${e(r.stoppedBy)}</p>
<h2>Executive summary</h2>
<div class="summary">${e(r.summary)
    .split(/\n{2,}/)
    .map((p) => `<p>${p}</p>`)
    .join("")}</div>
<div class="cards">${sevCards}</div>
<div class="grid2">
<div><h2>Findings by test mode</h2><table><tbody>${modeRows}<tr><th>Total</th><th class="num">${total}</th></tr></tbody></table></div>
<div><h2>Coverage</h2><table><tbody>
<tr><td>Pages visited</td><td class="num">${r.stats.pages}</td></tr>
<tr><td>Actions performed</td><td class="num">${r.stats.actions}</td></tr>
<tr><td>API endpoints exercised</td><td class="num">${r.stats.endpoints}</td></tr>
<tr><td>Links outside scope (not followed)</td><td class="num">${r.coverage.externalLinks.length}</td></tr>
<tr><td>Risky controls skipped</td><td class="num">${r.coverage.skippedRisky.length}</td></tr>
</tbody></table></div></div>
<div class="grid2"><div><h4>Pages</h4>${list(r.coverage.pages, "None")}</div><div><h4>Endpoints</h4>${list(r.coverage.endpoints, "None recorded")}</div></div>
${r.coverage.skippedRisky.length ? `<h4>Skipped for safety</h4>${list(r.coverage.skippedRisky, "")}` : ""}
<h2>Findings (${total})</h2>
${findings || '<p class="muted">No findings.</p>'}
<p class="meta" style="margin-top:40px">Generated by Netras Spider ${e(r.version)}. Test accounts: ${r.config.accounts.map((a) => e(`${a.role} (${a.username})`)).join(", ") || "none"}. Passwords are never stored in reports.</p>
</div></body></html>`;
}

/** The JSON export: the same record, pretty-printed. */
export function buildJsonReport(r: RunRecord): string {
  return JSON.stringify(r, null, 2);
}
