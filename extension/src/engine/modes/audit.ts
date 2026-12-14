// Site audit: checks 1–14 of the 16 (HTTPS and security headers, general headers, favicon, page titles, broken
// links, buttons, robots.txt, icons, logo, policies, cookie banner, header/footer alignment, responsiveness and the
// browser user-agent check). Mostly passive: it reads the response headers, cookies, TLS details and DOM of pages the
// spider opens, plus a few GET requests for well-known files. See ARCHITECTURE.md "v1.1" for the catalogue and rules.
import type { CheckId, Severity } from "../../shared/types.ts";
import { describeControl } from "../digest.ts";
import { analyzeGeneralHeaders, analyzeSecurityHeaders, cookieProblems, groupIssues, isLocalHost, isPrivateHost, isTrackingCookie, preventsCaching, tlsProblems, type HeaderIssue } from "../headers.ts";
import { AUDIT_SNAPSHOT, CONSENT_BANNER, RESPONSIVE_EXTRA, type PageSnap, type ResponsiveExtra } from "../pagesnap.ts";
import { humanSize, JWT_VALUE, STORAGE_KEY } from "../probes.ts";
import { canonicalUrl, inScope, sameOrigin, scopeRoot } from "../scope.ts";
import { type CdpCookie, type Session, shortUrl, StopError } from "../session.ts";
import { classifyPolicyLink, compareBrowserView, consentButtons, inconsistentRegions, isHomeLink, layoutProblems, listUrls, looksLikeRobots, parseRobots, robotsBlocksAll, sensitiveDisallows, titleProblems, unsupportedBrowserText, USER_AGENTS, type BrowserView, type Layout, type PolicyKind } from "../siteaudit.ts";
import { looksLikeSignIn } from "./api.ts";
import { knownPages } from "./common.ts";
import { isPressable, pressAndJudge } from "./explore.ts";
import { UI_AUDIT, type UiIssue } from "./ui.ts";

const MAX_PAGES = 15;
const MAX_EXTERNAL = 50;
const DESKTOP = { width: 1366, height: 768 };
const WIDTHS: { width: number; height: number; label: string; uiSize: string }[] = [
  { width: 320, height: 568, label: "320 px (small phone)", uiSize: "phone" },
  { width: 375, height: 667, label: "375 px (phone)", uiSize: "phone" },
  { width: 768, height: 1024, label: "768 px (tablet)", uiSize: "tablet" },
  { width: 1024, height: 768, label: "1024 px (small laptop)", uiSize: "tablet" },
  { width: 1440, height: 900, label: "1440 px (desktop)", uiSize: "desktop" },
  { width: 1920, height: 1080, label: "1920 px (large desktop)", uiSize: "desktop" },
];

type Ctx = {
  s: Session;
  root: string;
  /** Pages that loaded fine (status < 400), with what the page showed. */
  snaps: PageSnap[];
  /** Header/footer boxes at phone width, from the responsive pass. */
  phoneLayouts: Map<string, ResponsiveExtra>;
};

type Step = { id: CheckId; weight: number; run: (c: Ctx, until: number) => Promise<void> };

/** An application for an organisation's own people rather than a public website: it lives on a private network
 * address (10.x, 192.168.x, an intranet name). Localhost is not: that is usually a development copy of a public site,
 * and a sign-in page does not make a site internal either (public shops have one). */
function internalApp(c: Ctx): boolean {
  const host = new URL(c.root).hostname;
  return isPrivateHost(host) && !isLocalHost(host);
}

export async function runAudit(s: Session, deadline: number): Promise<void> {
  const root = scopeRoot(s.cfg.scope);
  if (!root) return;
  const start = Date.now();
  await s.resize(DESKTOP.width, DESKTOP.height, "desktop");
  const pages = await auditPages(s, Math.min(deadline, start + (deadline - start) * 0.15));
  const snaps = await snapshotPages(s, pages, Math.min(deadline, start + (deadline - start) * 0.35));
  s.say(`Audit: ${snaps.length} page(s) read: ${snaps.map((p) => shortUrl(p.url)).join(", ")}.`);
  const ctx: Ctx = { s, root, snaps, phoneLayouts: new Map() };
  const steps: Step[] = [
    { id: "https-headers", weight: 1, run: httpsHeaders },
    { id: "general-headers", weight: 0.2, run: generalHeaders },
    { id: "page-titles", weight: 0.1, run: titles },
    { id: "favicon", weight: 0.5, run: favicon },
    { id: "icons", weight: 0.1, run: icons },
    { id: "logo", weight: 0.1, run: logo },
    { id: "policies", weight: 0.6, run: policies },
    { id: "robots", weight: 0.6, run: robots },
    { id: "broken-links", weight: 1.5, run: externalLinks },
    { id: "cookie-banner", weight: 1, run: cookieBanner },
    { id: "responsive", weight: 2, run: responsive },
    { id: "header-footer", weight: 0.2, run: headerFooter },
    { id: "browsers", weight: 2.5, run: browsers },
    { id: "buttons", weight: 2, run: buttonsPass },
  ];
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i]!;
    s.check();
    const left = deadline - Date.now();
    if (left < 1500) {
      s.noteCheck(step.id, "The audit's time budget ran out before this part of the check.");
      continue;
    }
    const rest = steps.slice(i).reduce((a, x) => a + x.weight, 0);
    const until = Date.now() + left * (step.weight / rest);
    try {
      s.trail = [];
      await step.run(ctx, Math.max(until, Date.now() + 1500));
      s.markCheck(step.id);
    } catch (e) {
      if (e instanceof StopError || s.stoppedFlag) throw e;
      s.say(`Audit: the ${step.id} check hit a problem and moved on: ${(e as Error).message}`);
    }
  }
  await s.send("Emulation.setUserAgentOverride", { userAgent: s.baseUserAgent }).catch(() => {});
  await s.ensureInScope();
}

/** In-scope pages to audit: one per path, those that loaded, the scope root first. */
async function auditPages(s: Session, until: number): Promise<string[]> {
  const known = await knownPages(s, 10, until);
  const root = scopeRoot(s.cfg.scope)!;
  const byPath = new Map<string, string>();
  for (const p of [root, ...known]) {
    if (!inScope(p, s.cfg.scope)) continue;
    const doc = s.docs.get(canonicalUrl(p));
    if (doc && doc.status >= 400) continue;
    const u = new URL(p);
    const key = u.origin + u.pathname;
    if (!byPath.has(key) || (byPath.get(key)!.includes("?") && !p.includes("?"))) byPath.set(key, canonicalUrl(p));
  }
  return [...byPath.values()].slice(0, MAX_PAGES);
}

async function snapshotPages(s: Session, pages: string[], until: number): Promise<PageSnap[]> {
  const out = new Map<string, PageSnap>();
  for (const page of pages) {
    if (Date.now() > until && out.size >= 3) break;
    if (!(await s.navigate(page))) continue;
    const doc = s.docs.get(canonicalUrl(s.currentUrl));
    if (doc && doc.status >= 400) continue;
    const snap = await s.call(AUDIT_SNAPSHOT, STORAGE_KEY, JWT_VALUE).catch(() => null);
    if (!snap || !inScope(snap.url, s.cfg.scope)) continue;
    const key = canonicalUrl(snap.url);
    if (out.has(key)) continue;
    out.set(key, snap);
    s.snapshots.set(key, snap);
  }
  return [...out.values()];
}

// ---------- helpers ----------

const PRETTY: Record<string, string> = {
  "missing-hsts": "No Strict-Transport-Security (HSTS) header",
  "weak-hsts": "Weak Strict-Transport-Security (HSTS) header",
  "missing-csp": "No Content-Security-Policy header",
  "weak-csp": "Weak Content-Security-Policy",
  "missing-frame-protection": "No clickjacking protection (X-Frame-Options / frame-ancestors)",
  "missing-nosniff": "No X-Content-Type-Options: nosniff header",
  "missing-referrer-policy": "No safe Referrer-Policy header",
  "missing-permissions-policy": "No Permissions-Policy header",
  "missing-coop": "No Cross-Origin-Opener-Policy header",
  "server-version-disclosure": "Server header reveals the software version",
  "powered-by-disclosure": "Response headers reveal the technology stack",
  "missing-content-type": "No Content-Type header",
  "missing-charset": "No character set declared",
};

function where(n: number, total: number): string {
  return n === total ? (total === 1 ? "the page checked" : `all ${total} pages checked`) : `${n} of ${total} pages`;
}

function headerSteps(page: string, i: HeaderIssue): string[] {
  return [`Open ${page} in a new tab`, "Open DevTools → Network, reload the page and select the first (document) request", i.seen === "(absent)" || i.seen.startsWith("(") ? `Observe under Response Headers: there is no ${i.header} header ${i.seen === "(absent)" ? "" : i.seen}`.trim() : `Observe under Response Headers: ${i.header}: ${i.seen}`];
}

function reportGroups(c: Ctx, issues: { url: string; issues: HeaderIssue[] }[]): void {
  const total = issues.length;
  for (const g of groupIssues(issues)) {
    const name = PRETTY[g.issue.kind] ?? g.issue.problem;
    c.s.addFinding({
      severity: g.issue.severity,
      kind: g.issue.kind,
      title: `${name} on ${where(g.pages.length, total)}`,
      detail: `The server's response for ${g.pages.length === 1 ? "this page" : "these pages"} has ${g.issue.problem}. Pages: ${listUrls(g.pages.map(shortUrl), 10)}. Seen: ${g.seen.slice(0, 3).map((v) => (v.startsWith("(") ? v : `${g.issue.header}: ${v}`)).join(" | ")}.`,
      url: g.pages[0]!,
      steps: headerSteps(g.pages[0]!, g.issue),
      screenshot: false,
    });
  }
}

function okDocs(c: Ctx) {
  const out: { url: string; headers: Record<string, string>; html: boolean; snap?: PageSnap; security?: { protocol?: string; validTo?: number } }[] = [];
  const seen = new Set<string>();
  for (const snap of c.snaps) {
    const doc = c.s.docs.get(canonicalUrl(snap.url));
    if (!doc || doc.status >= 400 || seen.has(doc.url)) continue;
    seen.add(doc.url);
    out.push({ url: canonicalUrl(snap.url), headers: doc.headers, html: /html/i.test(doc.mimeType || doc.headers["content-type"] || ""), snap, security: doc.security });
  }
  return out;
}

// ---------- 1. HTTPS and security headers ----------

async function httpsHeaders(c: Ctx): Promise<void> {
  const { s, root } = c;
  const rootUrl = new URL(root);
  const https = rootUrl.protocol === "https:";
  const docs = okDocs(c).filter((d) => d.html);
  reportGroups(
    c,
    docs.map((d) => ({ url: d.url, issues: analyzeSecurityHeaders(d.headers, { https }) })),
  );
  if (!https) {
    const local = isLocalHost(rootUrl.hostname);
    s.addFinding({
      severity: local ? "info" : "major",
      kind: "not-https",
      title: `Site is served over plain HTTP (${rootUrl.origin})${local ? " — local development address" : ""}`,
      detail: `The site in scope uses ${rootUrl.origin} without TLS, so everything (including passwords and cookies) travels unencrypted.${local ? " This is a localhost address, which is normal while developing. Make sure the deployed site uses HTTPS." : ""}`,
      url: root,
      steps: [`Open ${root}`, "Observe the address bar: the page is marked “Not secure” and the URL starts with http://"],
      screenshot: false,
    });
    s.noteCheck("https-headers", "HSTS, TLS version and certificate expiry are only checked on HTTPS sites.");
  } else {
    await httpRedirect(c);
    const first = docs.find((d) => d.security);
    for (const t of first?.security ? tlsProblems(first.security, Date.now() / 1000) : []) {
      s.addFinding({
        severity: t.severity,
        kind: t.kind,
        title: t.kind === "weak-tls" ? `Outdated TLS protocol on ${rootUrl.host}` : `TLS certificate of ${rootUrl.host} ${t.severity === "critical" ? "has expired" : "expires soon"}`,
        detail: `For ${first!.url}, ${t.detail}.`,
        url: first!.url,
        steps: [`Open ${first!.url}`, "Open DevTools → Security (or click the padlock → Connection is secure → Certificate is valid)", `Observe: ${t.detail}`],
        screenshot: false,
      });
    }
  }
  // Mixed content.
  const mixed = [...s.mixedContent, ...c.snaps.flatMap((p) => p.mixed.map((m) => `${canonicalUrl(p.url)} → ${m}`))];
  if (https && mixed.length) {
    const page = mixed[0]!.split(" → ")[0]!;
    s.addFinding({
      severity: "major",
      kind: "mixed-content",
      title: `HTTPS pages load resources over plain HTTP (${mixed.length} found)`,
      detail: `Secure pages request insecure http:// resources: ${mixed.slice(0, 5).join(" · ")}.`,
      url: page,
      steps: [`Open ${page}`, "Open DevTools → Console", `Observe the "Mixed Content" warnings for ${mixed[0]!.split(" → ")[1]}`],
      screenshot: false,
    });
  }
  // Cookies.
  const urls = [root, ...c.snaps.map((p) => p.url)];
  const cookies = await s.cookiesFor(urls);
  const seenCookie = new Set<string>();
  for (const ck of cookies) {
    const key = `${ck.name}|${ck.domain}|${ck.path}`;
    if (seenCookie.has(key) || !urls.some((u) => cookieMatches(ck, u))) continue;
    seenCookie.add(key);
    const p = cookieProblems({ name: ck.name, domain: ck.domain, path: ck.path, secure: ck.secure, httpOnly: ck.httpOnly, sameSite: ck.sameSite, session: ck.session }, https);
    if (!p) continue;
    const short = p.problems[0]!.startsWith("no HttpOnly") ? "can be read by scripts (no HttpOnly)" : p.problems[0]!.startsWith("no Secure") ? "can travel over HTTP (no Secure flag)" : "has unsafe flags";
    s.addFinding({
      severity: p.severity,
      kind: "insecure-cookie",
      title: `Cookie "${ck.name}" ${short}`,
      detail: `The cookie ${ck.name} (domain ${ck.domain}, path ${ck.path}) has ${p.problems.join(" · ")}. Flags seen: Secure ${ck.secure ? "yes" : "no"}, HttpOnly ${ck.httpOnly ? "yes" : "no"}, SameSite ${ck.sameSite || "not set"}. The value is not shown in this report.`,
      url: root,
      steps: [`Open ${root}`, `Open DevTools → Application → Cookies → ${new URL(root).origin}`, `Observe the row "${ck.name}": HttpOnly ${ck.httpOnly ? "✓" : "is empty"}, Secure ${ck.secure ? "✓" : "is empty"}, SameSite ${ck.sameSite || "is empty"}`],
      screenshot: false,
    });
  }
}

function cookieMatches(ck: CdpCookie, url: string): boolean {
  try {
    const host = new URL(url).hostname;
    const d = ck.domain.replace(/^\./, "");
    return host === d || host.endsWith("." + d);
  } catch {
    return false;
  }
}

/** HTTPS scope: does http://host/ redirect to HTTPS? One GET navigation, allowed out of scope just once. */
async function httpRedirect(c: Ctx): Promise<void> {
  const { s, root } = c;
  const httpUrl = "http://" + new URL(root).host + "/";
  s.allowNavOnce.add(httpUrl);
  const loaded = s.waitFor("Page.loadEventFired", 10000).catch(() => null);
  const r = await s.send<{ errorText?: string }>("Page.navigate", { url: httpUrl }).catch((e) => ({ errorText: (e as Error).message }));
  if (!r.errorText) await loaded;
  await s.sleep(500);
  s.allowNavOnce.delete(httpUrl);
  const red = s.redirects.get(httpUrl);
  const doc = s.docs.get(canonicalUrl(httpUrl));
  if (red && /^https:/i.test(red.location)) {
    s.say(`Audit: ${httpUrl} redirects to ${red.location} (HTTP ${red.status}).`);
  } else if (doc && doc.status < 400 && !red) {
    s.addFinding({
      severity: "major",
      kind: "no-https-redirect",
      title: `http://${new URL(root).host}/ does not redirect to HTTPS`,
      detail: `Opening ${httpUrl} answers HTTP ${doc.status} over plain HTTP instead of redirecting to ${root}. Visitors who type the address without https:// stay on an unencrypted connection.`,
      url: httpUrl,
      steps: [`Open ${httpUrl} (type it with http://)`, `Observe that the page loads over HTTP (HTTP ${doc.status}, “Not secure”) instead of being redirected to https://`],
      screenshot: false,
    });
  } else if (red) {
    s.say(`Audit: ${httpUrl} redirects to ${red.location}, not to HTTPS.`);
    if (/^http:/i.test(red.location)) {
      s.addFinding({ severity: "major", kind: "no-https-redirect", title: `http://${new URL(root).host}/ redirects to another plain-HTTP address`, detail: `Opening ${httpUrl} redirects (HTTP ${red.status}) to ${red.location}, which is still unencrypted.`, url: httpUrl, steps: [`Open ${httpUrl}`, `Observe the redirect to ${red.location} (still http://)`], screenshot: false });
    }
  } else s.noteCheck("https-headers", `The plain-HTTP address ${httpUrl} did not answer (${r.errorText ?? "no response"}), so the HTTP→HTTPS redirect could not be checked.`);
  await s.ensureInScope(root);
}

// ---------- 2. General headers ----------

async function generalHeaders(c: Ctx): Promise<void> {
  const { s } = c;
  const docs = okDocs(c);
  reportGroups(
    c,
    docs.map((d) => ({ url: d.url, issues: analyzeGeneralHeaders(d.headers, { html: d.html, hasMetaCharset: !!d.snap?.metaCharset }) })),
  );
  const big = [...s.uncompressed.values()];
  if (big.length) {
    s.addFinding({
      severity: "info",
      kind: "no-compression",
      title: `${big.length} large text response(s) are sent without compression`,
      detail: `These responses are over 10 KB and have no Content-Encoding (gzip/br): ${big.slice(0, 5).map((b) => `${shortUrl(b.url)} (${b.mime}, ${humanSize(b.size)})`).join(" · ")}.`,
      url: big[0]!.url,
      steps: [`Open ${big[0]!.url}`, "Open DevTools → Network and select the request", "Observe under Response Headers: there is no Content-Encoding header"],
      screenshot: false,
    });
  }
  // Pages with a password field, or account pages while test accounts are configured, should not be cached.
  const sensitive = docs.filter((d) => d.snap?.forms.some((f) => f.hasPassword) || (s.cfg.accounts.length > 0 && /\/(account|profile|settings|billing|orders?|admin|me|dashboard)(\/|\.|$)/i.test(new URL(d.url).pathname)));
  const cached = sensitive.filter((d) => !preventsCaching(d.headers));
  if (cached.length) {
    s.addFinding({
      severity: "minor",
      kind: "sensitive-page-cached",
      title: `${cached.length} sign-in or account page(s) may be stored in the browser cache`,
      detail: `These pages show a password field or account data but their response has no "Cache-Control: no-store": ${cached.map((d) => `${shortUrl(d.url)} (Cache-Control: ${d.headers["cache-control"] ?? "absent"})`).slice(0, 6).join(" · ")}.`,
      url: cached[0]!.url,
      steps: [`Open ${cached[0]!.url}`, "Open DevTools → Network, reload and select the document request", `Observe under Response Headers: Cache-Control is ${cached[0]!.headers["cache-control"] ?? "absent"} (no no-store)`],
      screenshot: false,
    });
  }
}

// ---------- 4. Page titles ----------

async function titles(c: Ctx): Promise<void> {
  const { s, snaps } = c;
  const t = titleProblems(snaps.map((p) => ({ url: canonicalUrl(p.url), title: p.title })));
  for (const url of t.missing.slice(0, 10)) {
    s.addFinding({ severity: "minor", kind: "missing-title", title: `Page ${shortUrl(url)} has no title`, detail: `The page ${url} has ${snaps.find((p) => canonicalUrl(p.url) === url)?.hasTitle ? "an empty <title>" : "no <title> element"}, so the browser tab, bookmarks and search results show only the address.`, url, steps: [`Open ${url}`, "Observe the browser tab shows the URL instead of a page name (DevTools → Elements: no <title> text in <head>)"], screenshot: false });
  }
  for (const d of t.duplicates.slice(0, 10)) {
    s.addFinding({ severity: "minor", kind: "duplicate-title", title: `${d.urls.length} pages share the title "${d.title.slice(0, 60)}"`, detail: `These pages all have the title "${d.title}": ${listUrls(d.urls.map(shortUrl), 10)}. Users with several tabs open, and search engines, cannot tell them apart.`, url: d.urls[0]!, steps: [`Open ${d.urls[0]}`, `Open ${d.urls[1]} in another tab`, `Observe both tabs are named "${d.title.slice(0, 60)}"`], screenshot: false });
  }
  if (t.length.length) {
    const first = t.length[0]!;
    s.addFinding({ severity: "info", kind: "title-length", title: `${t.length.length} page title(s) are shorter than 10 or longer than 70 characters`, detail: `Titles outside 10–70 characters are cut off or say too little in search results and tabs: ${t.length.slice(0, 6).map((x) => `${shortUrl(x.url)} "${x.title.slice(0, 80)}" (${x.len})`).join(" · ")}.`, url: first.url, steps: [`Open ${first.url}`, `Observe the title "${first.title.slice(0, 80)}" has ${first.len} characters`], screenshot: false });
  }
  const noDesc = snaps.filter((p) => !(p.metaDescription ?? "").trim()).map((p) => canonicalUrl(p.url));
  if (noDesc.length) {
    s.addFinding({ severity: "info", kind: "missing-meta-description", title: `No meta description on ${where(noDesc.length, snaps.length)}`, detail: `These pages have no <meta name="description">, so search engines invent a snippet: ${listUrls(noDesc.map(shortUrl), 10)}.`, url: noDesc[0]!, steps: [`Open ${noDesc[0]}`, 'Open DevTools → Elements and look inside <head>', 'Observe there is no <meta name="description" …> element'], screenshot: false });
  }
}

// ---------- 3. Favicon ----------

async function favicon(c: Ctx, until: number): Promise<void> {
  const { s, root, snaps } = c;
  const status = new Map<string, { ok: boolean; why: string }>();
  const check = async (href: string): Promise<{ ok: boolean; why: string }> => {
    const known = status.get(href);
    if (known) return known;
    let res: { ok: boolean; why: string };
    if (inScope(href, s.cfg.scope)) {
      const r = await s.probe(href, { redirect: "follow" });
      const ct = r.headers["content-type"] ?? "";
      if (r.status >= 400 || r.status === 0) res = { ok: false, why: r.status ? `returns HTTP ${r.status}` : `could not be loaded (${r.error ?? "network error"})` };
      else if (r.size === 0) res = { ok: false, why: `returns HTTP ${r.status} with an empty body` };
      else if (/text\/html/i.test(ct)) res = { ok: false, why: `returns an HTML page (${ct}) instead of an image` };
      else res = { ok: true, why: `HTTP ${r.status}, ${ct || "no type"}, ${humanSize(r.size)}` };
    } else if (/^https?:/.test(href)) {
      const r = await s.probeExternal(href);
      res = r.status && r.status < 400 ? { ok: true, why: `HTTP ${r.status}` } : { ok: !r.status, why: r.status ? `returns HTTP ${r.status}` : "could not be checked" };
    } else res = { ok: true, why: "inline data URL" };
    status.set(href, res);
    return res;
  };
  const missing: string[] = [];
  for (const p of snaps) {
    if (Date.now() > until) break;
    const page = canonicalUrl(p.url);
    const icons = p.icons.filter((i) => /icon/.test(i.rel));
    if (!icons.length) {
      missing.push(page);
      continue;
    }
    const results = [];
    for (const i of icons.slice(0, 3)) results.push({ href: i.href, ...(await check(i.href)) });
    if (results.every((r) => !r.ok)) {
      const r = results[0]!;
      s.addFinding({
        severity: "minor",
        kind: "broken-favicon",
        title: `Favicon of ${shortUrl(page)} does not load (${shortUrl(r.href)} ${r.why})`,
        detail: `The page declares its icon as <link rel="icon" href="${r.href}">, which ${r.why}. The browser tab shows a blank or default icon.`,
        url: page,
        steps: [`Open ${page}`, `Open ${r.href} in a new tab`, `Observe that it ${r.why}`],
        screenshot: false,
      });
    }
  }
  if (missing.length) {
    const ico = new URL("/favicon.ico", root).toString();
    const r = await check(ico);
    if (!r.ok) {
      s.addFinding({
        severity: "minor",
        kind: "missing-favicon",
        title: `No favicon on ${where(missing.length, snaps.length)}`,
        detail: `These pages declare no <link rel="icon"> and the fallback ${ico} ${r.why}: ${listUrls(missing.map(shortUrl), 10)}.`,
        url: missing[0]!,
        steps: [`Open ${missing[0]}`, "Observe the browser tab shows a default (blank) icon", `Open ${ico} and observe it ${r.why}`],
        screenshot: false,
      });
    }
  }
}

// ---------- 8. Icons ----------

async function icons(c: Ctx): Promise<void> {
  const { s, snaps } = c;
  for (const p of snaps) {
    const page = canonicalUrl(p.url);
    if (p.brokenIcons.length) {
      s.addFinding({
        severity: "minor",
        kind: "broken-icon",
        title: `Broken icon on ${shortUrl(page)}: ${p.brokenIcons[0]!.replace(/ \(.*?\)/, "").slice(0, 110)}`,
        detail: `${p.brokenIcons.length} icon(s) on ${page} do not show: ${p.brokenIcons.slice(0, 4).join(" · ")}.`,
        url: page,
        steps: [`Open ${page}`, `Observe the missing icon (${p.brokenIcons[0]!.slice(0, 120)}). DevTools → Network shows the failed request`],
      });
    }
    if (p.unnamedIconControls.length && !s.hasFindingOf("unnamed-control", page)) {
      s.addFinding({
        severity: "minor",
        kind: "unnamed-control",
        title: `${p.unnamedIconControls.length} icon-only control(s) without an accessible name: ${shortUrl(page)}`,
        detail: `These buttons or links show only an icon and have no text, aria-label or title, so screen readers announce them as "button" or "link": ${p.unnamedIconControls.slice(0, 3).join(" · ")}.`,
        url: page,
        steps: [`Open ${page}`, "Open DevTools → Elements → Accessibility pane and select the icon button", "Observe its computed Name is empty"],
        screenshot: false,
      });
    }
  }
}

// ---------- 9. Logo ----------

async function logo(c: Ctx): Promise<void> {
  const { s, root, snaps } = c;
  const missing: string[] = [];
  for (const p of snaps) {
    const page = canonicalUrl(p.url);
    if (!p.logo) {
      missing.push(page);
      continue;
    }
    if (!p.logo.clickable) {
      s.addFinding({ severity: "minor", kind: "logo-not-clickable", title: `Logo on ${shortUrl(page)} is not clickable`, detail: `The logo (${p.logo.desc}) on ${page} is not inside a link, so clicking it does not take users back to the home page as they expect.`, url: page, steps: [`Open ${page}`, `Click the logo (${p.logo.desc}) in the header`, "Observe that nothing happens (the cursor does not become a hand and the page stays)"] });
    } else if (p.logo.href && !p.logo.namedHome && !isHomeLink(p.logo.href, root)) {
      s.addFinding({ severity: "minor", kind: "logo-wrong-link", title: `Logo on ${shortUrl(page)} links to ${shortUrl(p.logo.href)}, not the home page`, detail: `The logo (${p.logo.desc}) links to ${p.logo.href} instead of the home page ${root}.`, url: page, steps: [`Open ${page}`, `Click the logo (${p.logo.desc})`, `Observe the browser goes to ${p.logo.href} instead of ${root}`] });
    }
  }
  if (missing.length) {
    s.addFinding({ severity: "info", kind: "missing-logo", title: `No logo found in the header on ${where(missing.length, snaps.length)}`, detail: `No logo image, SVG or brand element was found in the header of: ${listUrls(missing.map(shortUrl), 10)}.`, url: missing[0]!, steps: [`Open ${missing[0]}`, "Observe the header has no logo"], screenshot: false });
  }
}

// ---------- 10. Policies ----------

async function policies(c: Ctx, until: number): Promise<void> {
  const { s, root, snaps } = c;
  const found = new Map<PolicyKind, { href: string; text: string; page: string; where: string }>();
  for (const p of snaps) {
    for (const l of [...p.links].sort((a, b) => (a.where === "footer" ? -1 : 0) - (b.where === "footer" ? -1 : 0))) {
      const k = classifyPolicyLink(l.text, l.href);
      if (k && !found.has(k)) found.set(k, { href: l.href, text: l.text || shortUrl(l.href), page: canonicalUrl(p.url), where: l.where });
    }
  }
  const NAMES: Record<PolicyKind, string> = { privacy: "privacy policy", terms: "terms of use", cookie: "cookie policy" };
  const KINDS: Record<PolicyKind, string> = { privacy: "missing-privacy-policy", terms: "missing-terms", cookie: "missing-cookie-policy" };
  const cookies = await s.cookiesFor([root]);
  // An internal application (on a private network address) is used by staff under the organisation's own policies;
  // a missing link there is worth knowing, not a defect of the page.
  const internal = internalApp(c);
  for (const k of ["privacy", "terms", "cookie"] as PolicyKind[]) {
    if (found.has(k)) continue;
    // Only strictly necessary cookies (sign-in, security) need no consent; a short note in the privacy policy covers them.
    const onlyEssential = cookies.every((x) => !isTrackingCookie(x.name));
    const sev: Severity = internal ? "info" : k === "privacy" ? "major" : k === "cookie" && (cookies.length === 0 || onlyEssential) ? "info" : "minor";
    s.addFinding({
      severity: sev,
      kind: KINDS[k],
      title: `No link to a ${NAMES[k]} on the site`,
      detail: `None of the ${snaps.length} pages checked (${listUrls(snaps.map((p) => shortUrl(p.url)), 5)}) links to a ${NAMES[k]} (looked for links whose text or address mentions ${k === "privacy" ? '"privacy", "data protection" or "GDPR"' : k === "terms" ? '"terms", "conditions" or "legal"' : '"cookie policy"'}).${k === "cookie" && cookies.length ? ` The site sets ${cookies.length} cookie(s)${onlyEssential ? ", none of them for tracking or advertising, so consent is not needed. Listing them in the privacy policy is enough" : ""}.` : ""}`,
      url: root,
      steps: [`Open ${root}`, "Look through the footer and navigation links", `Observe there is no "${NAMES[k]}" link`],
      screenshot: false,
    });
  }
  for (const [k, l] of found) {
    if (Date.now() > until) break;
    let status = 0;
    let why = "";
    if (inScope(l.href, s.cfg.scope)) {
      const r = await s.probe(l.href, { redirect: "follow" });
      status = r.status;
      why = r.error ?? "";
    } else {
      const r = await s.probeExternal(l.href);
      status = r.status;
      why = r.error ?? "";
    }
    if (status >= 400) {
      s.addFinding({
        severity: "major",
        kind: "broken-policy-link",
        title: `${NAMES[k].charAt(0).toUpperCase() + NAMES[k].slice(1)} link is broken: ${shortUrl(l.href)} returns ${status}`,
        detail: `The link "${l.text}" in the ${l.where === "body" ? "page" : l.where} of ${shortUrl(l.page)} points to ${l.href}, which answers HTTP ${status}. Users (and regulators) cannot read the ${NAMES[k]}.`,
        url: l.page,
        steps: [`Open ${l.page}`, `Click the link "${l.text}"${l.where !== "body" ? ` in the ${l.where}` : ""}`, `Observe the HTTP ${status} error page`],
      });
    } else if (!status) s.noteCheck("policies", `The ${NAMES[k]} link ${l.href} could not be checked (${why || "no response"}).`);
  }
}

// ---------- 7. robots.txt, sitemap, security.txt ----------

async function robots(c: Ctx): Promise<void> {
  const { s, root } = c;
  const url = new URL("/robots.txt", root).toString();
  const r = await s.probe(url, { keepBody: 20000 });
  const ct = r.headers["content-type"] ?? "";
  let sitemaps: string[] = [];
  // A private application (signed-out visitors land on a sign-in page) is right to keep search engines out, and
  // needs no sitemap.
  const home = await s.probe(root, { credentials: "omit", keepBody: 50000 });
  const privateSite = internalApp(c) || (home.redirected && /sign-?in|log-?in|auth|account/i.test(home.finalUrl)) || looksLikeSignIn(home.body);
  let blocksAll = false;
  if (r.status !== 200 || !looksLikeRobots(r.body, ct)) {
    s.addFinding({ severity: "minor", kind: "missing-robots-txt", title: `No robots.txt at ${url}`, detail: r.status === 200 ? `${url} answers 200 but with ${ct || "unknown content"} that is not a robots file (probably the site's normal page).` : `${url} answers ${r.status ? `HTTP ${r.status}` : `nothing (${r.error ?? "network error"})`}. Search engines get no crawling rules and no sitemap location.`, url, steps: [`Open ${url}`, r.status === 200 ? "Observe the response is an HTML page, not robots rules" : `Observe HTTP ${r.status || "error"}`], screenshot: false });
  } else {
    const parsed = parseRobots(r.body);
    sitemaps = parsed.sitemaps;
    blocksAll = robotsBlocksAll(parsed);
    if (blocksAll && privateSite) s.say("robots.txt keeps search engines out of the whole site. The site is private (signed-out visitors get a sign-in page), so that is intended.");
    else if (blocksAll) {
      s.addFinding({ severity: "major", kind: "robots-blocks-all", title: "robots.txt blocks every search engine from the whole site", detail: `${url} contains "User-agent: *" with "Disallow: /", so search engines will not index any page. That is right for a staging site and wrong for a public one.`, url, steps: [`Open ${url}`, 'Observe the lines "User-agent: *" and "Disallow: /"'], screenshot: false });
    }
    const sens = sensitiveDisallows(parsed);
    if (sens.length) {
      s.addFinding({ severity: "info", kind: "robots-reveals-paths", title: `robots.txt points to sensitive areas: ${sens.slice(0, 4).join(", ")}`, detail: `robots.txt is public. Its Disallow lines name paths that look sensitive (${sens.join(", ")}), which tells attackers where to look. Hiding a path from search engines does not protect it.`, url, steps: [`Open ${url}`, `Observe the line "Disallow: ${sens[0]}"`], screenshot: false });
    }
  }
  // Sitemap.
  let sitemapOk = false;
  let sitemapWhy = "";
  for (const sm of sitemaps.length ? sitemaps.slice(0, 2) : [new URL("/sitemap.xml", root).toString()]) {
    if (!inScope(sm, s.cfg.scope)) {
      sitemapOk = true; // a sitemap on another host (e.g. a CDN): declared, not ours to fetch
      break;
    }
    const x = await s.probe(sm, { keepBody: 400 });
    if (x.status === 200 && /<(urlset|sitemapindex)\b/i.test(x.body)) {
      sitemapOk = true;
      break;
    }
    sitemapWhy = `${sm} answers ${x.status ? `HTTP ${x.status}` : "nothing"}${x.status === 200 ? " but is not a sitemap" : ""}`;
  }
  if (!sitemapOk && (blocksAll || privateSite)) s.say("No sitemap, and none needed: the site is not meant to be indexed.");
  else if (!sitemapOk) {
    const sm = sitemaps[0] ?? new URL("/sitemap.xml", root).toString();
    s.addFinding({ severity: "minor", kind: "missing-sitemap", title: "No XML sitemap found", detail: `${sitemaps.length ? "robots.txt lists a sitemap, but" : "robots.txt has no Sitemap: line and"} ${sitemapWhy}. Search engines discover pages more slowly without a sitemap.`, url: sm, steps: [`Open ${url} and look for a "Sitemap:" line${sitemaps.length ? "" : " (there is none)"}`, `Open ${sm}`, `Observe: ${sitemapWhy}`], screenshot: false });
  }
  // security.txt.
  const st = new URL("/.well-known/security.txt", root).toString();
  const sx = await s.probe(st, { keepBody: 2000, credentials: "omit" });
  if (!(sx.status === 200 && /^\s*contact\s*:/im.test(sx.body))) {
    s.addFinding({ severity: "info", kind: "missing-security-txt", title: "No security.txt (security contact) file", detail: `${st} ${sx.redirected ? `redirects to ${shortUrl(sx.finalUrl)} (HTTP ${sx.status}) instead of serving the file` : `answers ${sx.status ? `HTTP ${sx.status}` : "nothing"}${sx.status === 200 ? " without a Contact: line" : ""}`}. Researchers who find a vulnerability have no published way to report it.`, url: st, steps: [`Open ${st}`, `Observe ${sx.redirected ? `it redirects to ${shortUrl(sx.finalUrl)}` : sx.status === 200 ? "there is no Contact: line" : `HTTP ${sx.status || "error"}`}`], screenshot: false });
  }
}

// ---------- 5. Broken links (external) ----------

async function externalLinks(c: Ctx, until: number): Promise<void> {
  const { s, snaps } = c;
  const where = new Map<string, { page: string; text: string; where: string }>();
  for (const p of snaps) for (const l of p.links) if (!inScope(l.href, s.cfg.scope) && /^https?:/i.test(l.href) && !where.has(l.href.split("#")[0]!)) where.set(l.href.split("#")[0]!, { page: canonicalUrl(p.url), text: l.text, where: l.where });
  for (const u of s.externalLinks) if (/^https?:/i.test(u) && !where.has(u.split("#")[0]!)) where.set(u.split("#")[0]!, { page: "", text: "", where: "" });
  const targets = [...where.keys()].filter((u) => !s.riskyUrl(u, where.get(u)!.text)).slice(0, MAX_EXTERNAL);
  const pageHttps = /^https:/i.test(c.root);
  let checked = 0;
  let unreachable = 0;
  let okCount = 0;
  const dns: { url: string; error: string }[] = [];
  for (const url of targets) {
    if (Date.now() > until) break;
    if (pageHttps && /^http:/i.test(url)) {
      unreachable++;
      continue; // an https page cannot fetch http:// (mixed content); not judged
    }
    const r = await s.probeExternal(url);
    checked++;
    const ctx = where.get(url)!;
    if (r.status && r.status < 400) okCount++;
    else if (r.status >= 400) {
      const page = ctx.page || c.root;
      s.addFinding({
        severity: r.status === 404 || r.status === 410 ? "minor" : "info",
        kind: "broken-external-link",
        title: `Broken external link: ${url.slice(0, 90)} returns ${r.status}`,
        detail: `${ctx.text ? `The link "${ctx.text}"${ctx.where && ctx.where !== "body" ? ` in the ${ctx.where}` : ""} on ${shortUrl(page)}` : "A link on the site"} points to ${url}, which answers HTTP ${r.status} (checked with ${r.method}, without cookies).`,
        url: page,
        steps: ctx.text ? [`Open ${page}`, `Click the link "${ctx.text}"`, `Observe the other site answers HTTP ${r.status}`] : [`Open ${url}`, `Observe HTTP ${r.status}`],
        screenshot: false,
      });
    } else if (/NAME_NOT_RESOLVED|ADDRESS_UNREACHABLE|CONNECTION_REFUSED/i.test(r.error ?? "")) dns.push({ url, error: r.error! });
    else unreachable++;
  }
  // Without a working connection every external link fails: only call one broken when others answered.
  for (const d of dns) {
    if (!okCount) {
      unreachable++;
      continue;
    }
    const ctx = where.get(d.url)!;
    const page = ctx.page || c.root;
    s.addFinding({ severity: "minor", kind: "broken-external-link", title: `Broken external link: ${d.url.slice(0, 90)} cannot be reached`, detail: `${ctx.text ? `The link "${ctx.text}" on ${shortUrl(page)}` : "A link on the site"} points to ${d.url}, which fails with ${d.error}.`, url: page, steps: ctx.text ? [`Open ${page}`, `Click the link "${ctx.text}"`, `Observe the browser error ${d.error}`] : [`Open ${d.url}`, `Observe ${d.error}`], screenshot: false });
  }
  s.noteCheck("broken-links", `External links: ${checked} of ${where.size} checked by status (HEAD, then GET), without cookies${unreachable ? `; ${unreachable} could not be checked (no network answer or mixed content)` : ""}.`);
}

// ---------- 11. Cookie banner ----------

async function cookieBanner(c: Ctx): Promise<void> {
  const { s, root, snaps } = c;
  const urls = [root, ...snaps.map((p) => p.url)];
  // A fresh visit: remember this origin's cookies, clear them, load the home page, look, then put them all back.
  const saved = (await s.cookiesFor(urls)).filter((ck) => urls.some((u) => cookieMatches(ck, u)));
  await deleteCookies(s, saved);
  const t0 = Date.now();
  let banner = { found: false, desc: "", text: "", buttons: [] as string[] };
  let fresh: CdpCookie[] = [];
  try {
    await s.navigate(root, [`Open DevTools → Application → Storage and click "Clear site data" for ${new URL(root).origin}`, `Open ${root}`]);
    await s.sleep(1200); // consent managers often load late
    banner = await s.call(CONSENT_BANNER).catch(() => banner);
    fresh = (await s.cookiesFor(urls)).filter((ck) => urls.some((u) => cookieMatches(ck, u)));
  } finally {
    await deleteCookies(s, await s.cookiesFor(urls).catch(() => []));
    await restoreCookies(s, saved);
  }
  const trackers = [...new Set(s.trackerRequests.filter((t) => t.at >= t0).map((t) => t.tracker))];
  const tracking = fresh.filter((ck) => isTrackingCookie(ck.name)).map((ck) => ck.name);
  const fresh1 = [`Open DevTools → Application → Storage and click "Clear site data" for ${new URL(root).origin}`, `Open ${root} and do not click anything on the cookie banner`];
  if (tracking.length || trackers.length) {
    s.addFinding({
      severity: "major",
      kind: "tracking-before-consent",
      title: `Tracking starts before consent on ${shortUrl(root)}${tracking.length ? ` (${tracking.slice(0, 3).join(", ")})` : ""}`,
      detail: `On a fresh visit to ${root}, before any choice on the cookie banner, the site ${tracking.length ? `set tracking cookie(s) ${tracking.join(", ")}` : ""}${tracking.length && trackers.length ? " and " : ""}${trackers.length ? `contacted tracker(s) ${trackers.join(", ")}` : ""}. Under GDPR/ePrivacy, non-essential cookies need consent first.`,
      url: root,
      steps: [...fresh1, tracking.length ? `Observe in DevTools → Application → Cookies that ${tracking[0]} is already set` : `Observe in DevTools → Network requests to ${trackers[0]}`],
    });
  }
  if (banner.found) {
    const b = consentButtons(banner.buttons);
    if (!b.reject.length) {
      s.addFinding({
        severity: "minor",
        kind: "no-reject-option",
        title: `Cookie banner has no Reject option (only ${banner.buttons.length ? banner.buttons.slice(0, 3).map((x) => `"${x}"`).join(", ") : "no buttons"})`,
        detail: `The cookie banner (${banner.desc}: "${banner.text.slice(0, 120)}") offers ${banner.buttons.map((x) => `"${x}"`).join(", ") || "no buttons"} but no way to refuse non-essential cookies as easily as accepting them.`,
        url: root,
        steps: [...fresh1, `Observe the banner offers ${banner.buttons.slice(0, 3).map((x) => `"${x}"`).join(", ")} and no "Reject" or "Necessary only" button`],
      });
    }
  } else if (tracking.length || trackers.length) {
    s.addFinding({ severity: "major", kind: "missing-cookie-banner", title: "No cookie consent banner although tracking cookies are used", detail: `A fresh visit to ${root} shows no cookie or consent banner, yet ${tracking.length ? `cookies ${tracking.join(", ")} are set` : `trackers ${trackers.join(", ")} are contacted`}.`, url: root, steps: [...fresh1, "Observe that no cookie banner appears"] });
  }
  s.noteCheck("cookie-banner", "Checked on a fresh visit: this site's cookies were cleared for the check and restored afterwards. Consent stored in localStorage is not cleared.");
}

async function deleteCookies(s: Session, cookies: CdpCookie[]): Promise<void> {
  for (const ck of cookies) await s.send("Network.deleteCookies", { name: ck.name, domain: ck.domain, path: ck.path }).catch(() => {});
}

async function restoreCookies(s: Session, cookies: CdpCookie[]): Promise<void> {
  if (!cookies.length) return;
  const params = cookies.map((ck) => {
    const hostOnly = !ck.domain.startsWith(".");
    const scheme = ck.secure || ck.sourceScheme === "Secure" ? "https" : "http";
    return {
      name: ck.name,
      value: ck.value,
      ...(hostOnly ? { url: `${scheme}://${ck.domain}${ck.path}` } : { domain: ck.domain }),
      path: ck.path,
      secure: ck.secure,
      httpOnly: ck.httpOnly,
      ...(ck.sameSite ? { sameSite: ck.sameSite } : {}),
      ...(ck.session ? {} : { expires: ck.expires }),
    };
  });
  await s.send("Network.setCookies", { cookies: params }).catch((e) => s.say(`Audit: could not restore cookies after the consent check: ${(e as Error).message}`));
}

// ---------- 13. Responsiveness ----------

async function responsive(c: Ctx, until: number): Promise<void> {
  const { s, snaps } = c;
  const pages = snaps.slice(0, 4).map((p) => canonicalUrl(p.url));
  for (const page of pages) {
    if (Date.now() > until) break;
    if (!(await s.navigate(page))) continue;
    const byKind = new Map<string, { widths: string[]; issue: UiIssue; severity: Severity }>();
    const extras = new Map<number, ResponsiveExtra>();
    for (const w of WIDTHS) {
      if (Date.now() > until + 3000) break;
      await s.resize(w.width, w.height, w.label);
      await s.sleep(200);
      const issues = await s.call(UI_AUDIT, w.uiSize, false).catch(() => [] as UiIssue[]);
      for (const i of issues.filter((x) => x.kind === "horizontal-overflow" || x.kind === "small-tap-target")) {
        const g = byKind.get(i.kind) ?? { widths: [], issue: i, severity: i.severity };
        g.widths.push(`${w.width}`);
        if (w.width <= 768 && i.kind === "horizontal-overflow") g.severity = "major";
        byKind.set(i.kind, g);
      }
      const ex = await s.call(RESPONSIVE_EXTRA).catch(() => null);
      if (ex) extras.set(w.width, ex);
    }
    await s.resize(DESKTOP.width, DESKTOP.height, "desktop");
    for (const [kind, g] of byKind) {
      if (s.hasFindingOf(kind, page)) continue;
      const first = WIDTHS.find((w) => w.width === Number(g.widths[0]))!;
      s.addFinding({
        severity: g.severity,
        kind,
        title: kind === "horizontal-overflow" ? `Page is wider than the screen at ${g.widths.join(", ")} px: ${shortUrl(page)}` : `Tap targets smaller than 24×24 px at ${g.widths.join(", ")} px: ${shortUrl(page)}`,
        detail: `${g.issue.detail}${g.issue.examples.length ? " Examples: " + g.issue.examples.join(" · ") + "." : ""}`,
        url: page,
        steps: [`Open ${page}`, `Resize the window to ${first.width}×${first.height} (DevTools device toolbar, Ctrl+Shift+M)`, `Observe: ${g.issue.title}`],
        screenshot: false,
      });
    }
    const phone = extras.get(375) ?? extras.get(320);
    const desk = extras.get(1440) ?? extras.get(1920);
    if (phone) c.phoneLayouts.set(page, phone);
    const small = extras.get(320)?.smallText.count ? extras.get(320)! : phone;
    if (small && small.smallText.count >= 3) {
      s.addFinding({ severity: "minor", kind: "small-text", title: `Text smaller than 12 px on phones: ${shortUrl(page)}`, detail: `At ${small.width} px wide, ${small.smallText.count} text element(s) use a font smaller than 12 px, which is hard to read on a phone: ${small.smallText.examples.join(" · ")}.`, url: page, steps: [`Open ${page}`, `Resize the window to ${small.width} px wide (DevTools device toolbar)`, `Observe the small text, e.g. ${small.smallText.examples[0]}`] });
    }
    if (phone && desk && desk.navVisible >= 3 && phone.navVisible < desk.navVisible * 0.5 && !phone.hasToggle) {
      s.addFinding({ severity: "major", kind: "content-hidden-on-mobile", title: `Main navigation is unreachable on phones: ${shortUrl(page)}`, detail: `At desktop width the main navigation shows ${desk.navVisible} links. At ${phone.width} px only ${phone.navVisible} are visible and there is no menu button to reach the rest.`, url: page, steps: [`Open ${page}`, `Resize the window to ${phone.width} px wide`, "Observe the navigation links disappear and no menu (☰) button appears"] });
    }
  }
  const noViewport = snaps.filter((p) => !p.viewport).map((p) => canonicalUrl(p.url)).filter((u) => !c.s.hasFindingOf("no-viewport-meta", u));
  if (noViewport.length) {
    s.addFinding({ severity: "minor", kind: "no-viewport-meta", title: `No mobile viewport tag on ${where(noViewport.length, snaps.length)}`, detail: `These pages have no <meta name="viewport" content="width=device-width, initial-scale=1">, so phones render them zoomed out: ${listUrls(noViewport.map(shortUrl), 10)}.`, url: noViewport[0]!, steps: [`Open ${noViewport[0]} on a phone (or DevTools device toolbar)`, "Observe the page is shown zoomed out with tiny text"], screenshot: false });
  }
  s.noteCheck("responsive", `Checked at ${WIDTHS.map((w) => w.width).join(", ")} px wide on ${Math.min(pages.length, 4)} page(s).`);
}

// ---------- 12. Header and footer ----------

async function headerFooter(c: Ctx): Promise<void> {
  const { s, snaps } = c;
  const noHeader = snaps.filter((p) => !p.header).map((p) => canonicalUrl(p.url));
  // Web apps with a sidebar (a tall, narrow navigation column) put account and policy links there and have no page
  // footer by design; only content sites are expected to have one.
  const sidebar = (p: PageSnap) => !!p.header && p.header.height > p.viewportHeight * 0.6 && p.header.right - p.header.left < 400;
  // The screens of an internal application (dashboards, settings) have no page footer by design either.
  const noFooter = internalApp(c) ? [] : snaps.filter((p) => !p.footer && !sidebar(p)).map((p) => canonicalUrl(p.url));
  if (noHeader.length) s.addFinding({ severity: "minor", kind: "missing-header", title: `No page header on ${where(noHeader.length, snaps.length)}`, detail: `No <header> (or role="banner") or top navigation was found on: ${listUrls(noHeader.map(shortUrl), 10)}.`, url: noHeader[0]!, steps: [`Open ${noHeader[0]}`, "Observe the page has no header with the site name and navigation"], screenshot: false });
  if (noFooter.length) s.addFinding({ severity: "minor", kind: "missing-footer", title: `No page footer on ${where(noFooter.length, snaps.length)}`, detail: `No <footer> (or role="contentinfo") was found on: ${listUrls(noFooter.map(shortUrl), 10)}.`, url: noFooter[0]!, steps: [`Open ${noFooter[0]}`, "Scroll to the bottom and observe there is no footer"], screenshot: false });
  for (const [kind, region] of [["header-inconsistent", "header"], ["footer-inconsistent", "footer"]] as const) {
    const diffs = inconsistentRegions(snaps.map((p) => ({ url: canonicalUrl(p.url), links: p[region]?.links ?? null, height: p[region]?.height ?? 0 })));
    for (const d of diffs.slice(0, 5)) {
      const parts = [d.missing.length ? `missing link(s) ${d.missing.slice(0, 5).map((x) => `"${x}"`).join(", ")}` : "", d.extra.length ? `extra link(s) ${d.extra.slice(0, 5).map((x) => `"${x}"`).join(", ")}` : "", d.height ? `height ${d.height.mine} px instead of ${d.height.usual} px` : ""].filter(Boolean);
      s.addFinding({ severity: "minor", kind, title: `The ${region} on ${shortUrl(d.url)} differs from other pages`, detail: `Compared with most pages, the ${region} of ${d.url} has ${parts.join(" · ")}.`, url: d.url, steps: [`Open ${c.root}`, `Open ${d.url}`, `Observe the ${region} changes: ${parts[0]}`], screenshot: false });
    }
  }
  for (const p of snaps) {
    const page = canonicalUrl(p.url);
    const layouts: { label: string; size: string; l: Layout }[] = [{ label: `desktop (${p.width} px)`, size: `${p.width}×${p.viewportHeight}`, l: { width: p.width, viewportHeight: p.viewportHeight, docHeight: p.docHeight, header: p.header, footer: p.footer } }];
    const ph = c.phoneLayouts.get(page);
    if (ph) layouts.push({ label: `phone (${ph.width} px)`, size: `${ph.width}×${ph.viewportHeight}`, l: { width: ph.width, viewportHeight: ph.viewportHeight, docHeight: ph.docHeight, header: ph.header, footer: ph.footer } });
    const problems = layouts.flatMap((x) => layoutProblems(x.l).map((m) => ({ at: x, m })));
    if (!problems.length) continue;
    const first = problems[0]!;
    s.addFinding({
      severity: "minor",
      kind: "header-footer-misaligned",
      title: `Header/footer misaligned on ${shortUrl(page)} (${[...new Set(problems.map((x) => x.at.label.split(" ")[0]))].join(" and ")})`,
      detail: `On ${page}: ${problems.slice(0, 4).map((x) => `at ${x.at.label}, ${x.m}`).join(" · ")}.`,
      url: page,
      steps: [`Open ${page}`, ...(first.at.label.startsWith("phone") ? [`Resize the window to ${first.at.size} (DevTools device toolbar)`] : [`Use a ${first.at.size} window`]), `Observe: ${first.m}`],
    });
  }
}

// ---------- 14. Browsers (user-agent emulation) ----------

async function browsers(c: Ctx, until: number): Promise<void> {
  const { s, root, snaps } = c;
  s.noteCheck("browsers", "This is user-agent emulation in Chromium: it finds server-side browser sniffing and user-agent-dependent breakage, not rendering-engine differences.");
  const pages = [canonicalUrl(root), ...snaps.map((p) => canonicalUrl(p.url)).filter((u) => u !== canonicalUrl(root))].slice(0, 2);
  const view = async (page: string): Promise<BrowserView | null> => {
    const { result, w } = await s.capture(() => s.navigate(page));
    if (!result) return null;
    // Pages that fill in after loading (dashboards, "Loading…") are read once their text has stopped changing.
    const read = () => s.evaluate<{ title: string; text: string }>("({ title: document.title, text: (document.body && document.body.innerText || '').slice(0, 20000) })").catch(() => ({ title: "", text: "" }));
    let info = await read();
    for (let i = 0; i < 4; i++) {
      await s.sleep(1200);
      const next = await read();
      const settled = Math.abs(next.text.length - info.text.length) <= Math.max(20, info.text.length * 0.05);
      info = next;
      if (settled) break;
    }
    return { status: w.documentStatus, title: info.title, textLength: info.text.length, exceptions: w.exceptions, unsupported: unsupportedBrowserText(info.text) };
  };
  const emulate = async (ua: { ua: string; platform?: string } | null, size: { width: number; height: number; mobile: boolean }) => {
    // The reference view is Chrome, named explicitly: run in Firefox, the browser's own user agent is Firefox's.
    const ref = ua ?? USER_AGENTS[0]!;
    await s.send("Emulation.setUserAgentOverride", { userAgent: ref.ua, platform: ref.platform });
    await s.send("Emulation.setDeviceMetricsOverride", { width: size.width, height: size.height, deviceScaleFactor: size.mobile ? 2 : 1, mobile: size.mobile });
    await s.send("Emulation.setTouchEmulationEnabled", size.mobile ? { enabled: true, maxTouchPoints: 5 } : { enabled: false }).catch(() => {});
  };
  await s.send("Network.setCacheDisabled", { cacheDisabled: true }).catch(() => {});
  try {
    await emulate(null, { ...DESKTOP, mobile: false });
    const base = new Map<string, BrowserView>();
    for (const p of pages) {
      const v = await view(p);
      if (v) base.set(p, v);
    }
    // A phone browser is compared with plain Chrome at the same phone size: a phone layout shows less text by design,
    // and that is not the user agent's doing.
    const phoneBase = new Map<string, BrowserView | null>();
    const baselineAt = async (p: string, ua: { width: number; height: number; mobile: boolean }) => {
      if (!ua.mobile) return base.get(p);
      const key = `${ua.width}x${ua.height}|${p}`;
      if (!phoneBase.has(key)) {
        await emulate(null, ua);
        phoneBase.set(key, await view(p));
      }
      return phoneBase.get(key) ?? undefined;
    };
    let tested = 0;
    for (const ua of USER_AGENTS) {
      if (Date.now() > until) break;
      tested++;
      for (const p of pages) {
        const b = await baselineAt(p, ua);
        if (!b) continue;
        await emulate(ua, ua);
        let v = await view(p);
        if (!v) continue;
        let cmp = compareBrowserView(b, v);
        // Live pages change from one load to the next: a difference must show twice.
        if (cmp.differences.length && !cmp.blocked) {
          v = await view(p);
          if (!v) continue;
          cmp = compareBrowserView(b, v);
        }
        const setup = ["Open Chrome DevTools → ⋮ → More tools → Network conditions", `Untick "Use browser default" under User agent and enter: ${ua.ua}`, ...(ua.mobile ? [`Turn on the device toolbar (Ctrl+Shift+M) at ${ua.width}×${ua.height}`] : []), `Open ${p}`];
        if (cmp.blocked) {
          s.addFinding({ severity: "major", kind: "browser-blocked", title: `${shortUrl(p)} blocks ${ua.name}: ${cmp.blocked.slice(0, 90)}`, detail: `With the ${ua.name} user agent, ${cmp.blocked} (Chrome shows the page normally: "${b.title.slice(0, 60)}"). Visitors using ${ua.name} cannot use the page.`, url: p, steps: [...setup, `Observe: ${cmp.blocked}`] });
        } else if (cmp.differences.length) {
          s.addFinding({ severity: "minor", kind: "browser-difference", title: `${shortUrl(p)} behaves differently in ${ua.name}`, detail: `With the ${ua.name} user agent the page shows ${cmp.differences.join(" · ")}, compared with the normal browser.`, url: p, steps: [...setup, `Observe: ${cmp.differences[0]}`] });
        }
      }
    }
    s.noteCheck("browsers", `Emulated ${tested} of ${USER_AGENTS.length} browsers (${USER_AGENTS.slice(0, tested).map((u) => u.name).join(", ")}) on ${pages.length} page(s).`);
  } finally {
    await s.send("Emulation.setUserAgentOverride", { userAgent: s.baseUserAgent }).catch(() => {});
    await s.send("Emulation.setTouchEmulationEnabled", { enabled: false }).catch(() => {});
    await s.send("Network.setCacheDisabled", { cacheDisabled: false }).catch(() => {});
    await s.resize(DESKTOP.width, DESKTOP.height, "desktop").catch(() => {});
  }
}

// ---------- 6. Buttons (those explore did not press) ----------

async function buttonsPass(c: Ctx, until: number): Promise<void> {
  const { s, snaps } = c;
  let pressed = 0;
  for (const snap of snaps.slice(0, 10)) {
    if (Date.now() > until) break;
    const page = canonicalUrl(snap.url);
    if (!snap.buttons) continue;
    if (!(await s.navigate(page))) continue;
    let info = await s.read();
    const tried = new Set<string>();
    for (let n = 0; n < 15 && Date.now() < until; n++) {
      const ctl = info.raw.controls.find((x) => (x.tag === "button" || x.role === "button" || x.inputType === "button") && isPressable(x, page) && !tried.has(describeControl(x)) && !s.hasButton(page, describeControl(x)));
      if (!ctl) break;
      const label = describeControl(ctl);
      tried.add(label);
      if (info.riskyReasons.has(ctl.id)) {
        s.skippedRisky.add(`${label} on ${shortUrl(page)} (${info.riskyReasons.get(ctl.id)!.join(", ")})`);
        s.recordButton(page, label, "skipped-risky");
        continue;
      }
      const r = await pressAndJudge(s, ctl, page);
      if (!r.clicked) continue;
      pressed++;
      if (r.moved || !sameOrigin(s.currentUrl, page)) {
        if (!(await s.navigate(page))) break;
      }
      info = await s.read();
    }
  }
  const all = [...s.buttons.values()];
  s.noteCheck("buttons", `${all.filter((b) => b.result !== "skipped-risky" && b.result !== "disabled").length} button(s) pressed (${pressed} by the audit), ${all.filter((b) => b.result === "skipped-risky").length} skipped as risky at the ${s.cfg.safety} level.`);
}
