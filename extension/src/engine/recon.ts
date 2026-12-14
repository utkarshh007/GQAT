// Recon: before any test mode runs, GQAT maps the whole application, the way a penetration tester starts an
// engagement. It reads the page it starts on, follows links through the raw HTML of every page it finds, reads
// robots.txt and the sitemaps, pulls routes and API endpoints out of the application's own JavaScript, looks for API
// descriptions (OpenAPI / Swagger) and checks a short list of common hidden paths. Every candidate is then checked
// with a single GET: is it a live page, behind sign-in, forbidden, missing (including "soft 404s", where a server
// answers 200 for everything) or broken. Pages that exist but that nothing links to are marked as hidden.
//
// Recon never clicks, types or submits anything: it only reads, with read-only GET requests from inside the tested
// page (same rules as every probe: in scope only, never a risky URL such as sign-out or delete, at most 4 a second).
// The result is the application map: it is shown in the Live tab (and the run can pause there for review), it feeds
// every test mode its list of pages and endpoints, and it is printed in the report.
import type { SurfaceEndpoint, SurfaceForm, SurfaceMap, SurfacePage, SurfaceSource, SurfaceStatus } from "../shared/types.ts";
import { endpointKey } from "./apivariants.ts";
import { canonicalUrl, inScope, normalizeScope, parseScopeEntry } from "./scope.ts";
import { type ProbeResult, type Session, shortUrl } from "./session.ts";
import { parseRobots } from "./siteaudit.ts";

/** Common places for pages that are often not linked from anywhere. Read with GET only. */
export const COMMON_PATHS = [
  "/admin", "/administrator", "/admin/login", "/dashboard", "/login", "/signin", "/register", "/signup", "/account",
  "/profile", "/settings", "/users", "/user", "/api", "/api/v1", "/graphql", "/docs", "/swagger", "/swagger-ui",
  "/swagger-ui.html", "/status", "/health", "/metrics", "/debug", "/console", "/test", "/staging", "/old", "/backup",
  "/beta", "/internal", "/manage", "/panel", "/cms", "/portal", "/support", "/help", "/search", "/cart", "/checkout",
  "/orders", "/reports", "/upload", "/uploads", "/files",
];

/** Where API descriptions usually live. */
export const OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs", "/api/swagger.json", "/swagger/v1/swagger.json"];

const ASSET = /\.(m?js|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|zip|gz|txt|xml)$/i;
const API_PATH = /(^|\/)(api|graphql|rest|rpc|ajax|v\d+)(\/|$)/i;
const TEMPLATE = /(^|\/)(:[A-Za-z_]\w*|\{[^}/]+\}|\[[^\]/]+\])(?=\/|$)/;

/** Limits: recon is a first pass, so it bounds how much it reads. */
const MAX_HTML_PAGES = 60;
const MAX_SCRIPTS = 12;
const MAX_SITEMAPS = 5;
const MAX_CHECKS = 220;

// ---------------------------------------------------------------------------------------------------------------
// Parsing (pure, unit-tested)
// ---------------------------------------------------------------------------------------------------------------

const resolve = (href: string, base: string): string | null => {
  try {
    const u = new URL(href.replace(/&amp;/g, "&"), base);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    u.hash = "";
    return u.toString();
  } catch {
    return null;
  }
};

const attr = (tag: string, name: string): string | undefined => new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag)?.slice(1).find((v) => v !== undefined);

/** Links, script files and forms in an HTML document, resolved against its URL. */
export function parseHtml(html: string, base: string): { links: string[]; scripts: string[]; forms: Omit<SurfaceForm, "page">[]; title: string } {
  const links = new Set<string>();
  for (const m of html.matchAll(/<(?:a|area|link|iframe|frame)\b[^>]*>/gi)) {
    const tag = m[0];
    if (/^<link/i.test(tag) && !/\brel\s*=\s*["']?(?:alternate|next|prev|canonical)\b/i.test(tag)) continue;
    const href = attr(tag, "href") ?? attr(tag, "src");
    const u = href && !/^(javascript|mailto|tel|data):/i.test(href.trim()) ? resolve(href.trim(), base) : null;
    if (u) links.add(u);
  }
  const scripts = new Set<string>();
  for (const m of html.matchAll(/<script\b[^>]*>/gi)) {
    const src = attr(m[0], "src");
    const u = src ? resolve(src.trim(), base) : null;
    if (u) scripts.add(u);
  }
  const forms: Omit<SurfaceForm, "page">[] = [];
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const action = resolve(attr(m[1]!, "action")?.trim() || base, base) ?? base;
    const method = (attr(m[1]!, "method") || "GET").toUpperCase();
    const fields = new Set<string>();
    for (const f of m[2]!.matchAll(/<(?:input|select|textarea|button)\b[^>]*>/gi)) {
      const name = attr(f[0], "name");
      const type = (attr(f[0], "type") || "").toLowerCase();
      if (name && type !== "submit" && type !== "button") fields.add(name);
    }
    forms.push({ action, method: method === "POST" ? "POST" : "GET", fields: [...fields].slice(0, 30) });
  }
  const title = (/<title[^>]*>([\s\S]*?)<\/title>/i.exec(html)?.[1] ?? "").replace(/\s+/g, " ").trim().slice(0, 120);
  return { links: [...links], scripts: [...scripts], forms, title };
}

/** Page URLs and nested sitemaps listed in a sitemap or sitemap index. */
export function parseSitemap(xml: string): { urls: string[]; sitemaps: string[] } {
  const locs = [...xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]!.replace(/&amp;/g, "&"));
  return /<sitemapindex\b/i.test(xml) ? { urls: [], sitemaps: locs } : { urls: locs, sitemaps: [] };
}

/** The paths robots.txt names (Allow and Disallow, for any crawler), without wildcards. */
export function robotsPaths(text: string): { paths: string[]; sitemaps: string[] } {
  const r = parseRobots(text);
  const paths = new Set<string>();
  for (const g of r.groups) {
    for (const p of [...g.disallow, ...g.allow]) {
      const clean = p.split(/[*$]/)[0]!;
      if (clean.length > 1 && clean.startsWith("/")) paths.add(clean);
    }
  }
  return { paths: [...paths], sitemaps: r.sitemaps };
}

/**
 * Routes and API endpoints named in an application's JavaScript: string literals that look like site paths
 * ("/account/orders", "/api/v2/users/:id") and absolute URLs in scope. Paths with route parameters (":id", "{id}",
 * "[id]") are templates: listed on the map, not requested.
 */
export function extractFromScript(js: string, base: string, scope: string[]): { pages: string[]; endpoints: string[]; templates: string[] } {
  const pages = new Set<string>();
  const endpoints = new Set<string>();
  const templates = new Set<string>();
  const consider = (raw: string) => {
    if (raw.length < 2 || raw.length > 140 || raw.startsWith("//") || /\s|\.\.|\/\/|\$\{|\\/.test(raw.slice(1))) return;
    if (!/^\/[A-Za-z_~]/.test(raw)) return;
    const path = raw.split(/[?#]/)[0]!;
    if (ASSET.test(path) || /^\/(node_modules|static|assets|_next\/static|webpack|src)\//i.test(path)) return;
    if (TEMPLATE.test(path)) {
      templates.add(path);
      return;
    }
    const u = resolve(raw, base);
    if (!u || !inScope(u, scope)) return;
    (API_PATH.test(path) ? endpoints : pages).add(u);
  };
  for (const m of js.matchAll(/["'`](\/[A-Za-z0-9_\-~./:{}[\]?=&%]{1,140})["'`]/g)) consider(m[1]!);
  for (const m of js.matchAll(/["'`](https?:\/\/[^"'`\s<>]{4,200})["'`]/g)) {
    const u = resolve(m[1]!, base);
    if (!u || !inScope(u, scope)) continue;
    const p = new URL(u);
    consider(p.pathname + p.search);
  }
  const cap = (s: Set<string>) => [...s].slice(0, 300);
  return { pages: cap(pages), endpoints: cap(endpoints), templates: cap(templates) };
}

/** Operations an OpenAPI / Swagger document describes, as method and absolute URL. Parameterised paths are templates. */
export function parseOpenApi(text: string, base: string): { method: string; url: string; template: boolean }[] {
  let doc: any;
  try {
    doc = JSON.parse(text);
  } catch {
    return [];
  }
  if (!doc || typeof doc !== "object" || typeof doc.paths !== "object" || !(doc.openapi || doc.swagger)) return [];
  let prefix = "";
  if (typeof doc.basePath === "string") prefix = doc.basePath.replace(/\/+$/, "");
  const server = Array.isArray(doc.servers) ? doc.servers[0]?.url : undefined;
  if (typeof server === "string") {
    try {
      prefix = new URL(server, base).pathname.replace(/\/+$/, "");
    } catch {
      /* keep */
    }
  }
  const out: { method: string; url: string; template: boolean }[] = [];
  for (const [path, ops] of Object.entries(doc.paths as Record<string, unknown>)) {
    if (!ops || typeof ops !== "object") continue;
    for (const method of Object.keys(ops)) {
      if (!/^(get|post|put|patch|delete|head|options)$/i.test(method)) continue;
      const url = resolve(prefix + path, base);
      if (url) out.push({ method: method.toUpperCase(), url, template: /\{[^}]+\}/.test(path) });
      if (out.length >= 400) return out;
    }
  }
  return out;
}

/** The response to a path that cannot exist: how this server answers "not found". */
export type Baseline = { status: number; size: number; finalUrl: string };

/** What a GET of a candidate says about it. `baseline` catches servers that answer 200 (or redirect home) for anything. */
export function classify(r: Pick<ProbeResult, "status" | "size" | "finalUrl" | "redirected" | "error">, url: string, baseline?: Baseline): SurfaceStatus {
  if (r.error === "risky URL") return "skipped";
  if (r.error === "out of scope") return "skipped";
  if (!r.status) return "error";
  if (r.status === 401) return "needs-sign-in";
  if (r.status === 403) return "forbidden";
  if (r.status === 404 || r.status === 410) return "not-found";
  if (r.status >= 500) return "error";
  const final = (() => {
    try {
      return new URL(r.finalUrl || url);
    } catch {
      return null;
    }
  })();
  const asked = new URL(url);
  if (r.redirected && final && /(log-?in|sign-?in|auth|sso|session|account\/login)/i.test(final.pathname) && !/(log-?in|sign-?in)/i.test(asked.pathname)) return "needs-sign-in";
  if (r.status >= 200 && r.status < 300) {
    if (baseline && baseline.status >= 200 && baseline.status < 300) {
      if (Math.abs(r.size - baseline.size) <= Math.max(64, baseline.size * 0.03)) return "not-found";
      if (r.redirected && baseline.finalUrl && canonicalUrl(r.finalUrl) === canonicalUrl(baseline.finalUrl)) return "not-found";
    }
    return "live";
  }
  // 400 or 405 to a plain GET: something is there (an API that wants other input or another method).
  if (r.status === 400 || r.status === 405) return "live";
  return "redirect";
}

/** Technologies visible in the response headers and HTML of the start page. */
export function fingerprint(headers: Record<string, string>, html: string): string[] {
  const out = new Set<string>();
  const h = (k: string) => headers[k] ?? headers[k.toLowerCase()] ?? "";
  if (h("server")) out.add(`Server: ${h("server").slice(0, 60)}`);
  if (h("x-powered-by")) out.add(`Powered by: ${h("x-powered-by").slice(0, 60)}`);
  const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i.exec(html)?.[1];
  if (gen) out.add(`Generator: ${gen.slice(0, 60)}`);
  const signs: [RegExp, string][] = [
    [/__NEXT_DATA__|\/_next\//, "Next.js"],
    [/__NUXT__|\/_nuxt\//, "Nuxt"],
    [/ng-version=|ng-app\b/, "Angular"],
    [/data-reactroot|react(-dom)?(\.production)?(\.min)?\.js/i, "React"],
    [/vue(\.runtime)?(\.global)?(\.prod)?(\.min)?\.js|data-v-[0-9a-f]{6,}/i, "Vue"],
    [/svelte-[a-z0-9]{5,}/, "Svelte"],
    [/jquery[.-]?\d?[\w.]*\.js/i, "jQuery"],
    [/wp-content|wp-includes/, "WordPress"],
    [/\/sites\/default\/files|Drupal\.settings/, "Drupal"],
    [/csrf-token" content=|laravel/i, "Laravel"],
    [/__VIEWSTATE/, "ASP.NET Web Forms"],
    [/shopify/i, "Shopify"],
    [/bootstrap(\.min)?\.(css|js)/i, "Bootstrap"],
    [/tailwind/i, "Tailwind CSS"],
  ];
  for (const [re, name] of signs) if (re.test(html)) out.add(name);
  return [...out].slice(0, 12);
}

// ---------------------------------------------------------------------------------------------------------------
// Running recon
// ---------------------------------------------------------------------------------------------------------------

type Candidate = { url: string; sources: Set<SurfaceSource>; linked: boolean };

/** Runs recon within `deadline` and returns the application map. Feeds the pages it finds to the run's queue. */
export async function runRecon(s: Session, deadline: number): Promise<SurfaceMap> {
  const t0 = Date.now();
  const scope = normalizeScope(s.cfg.scope);
  const signedIn = s.cfg.accounts.length > 0;
  const credentials = signedIn ? "include" : "omit";
  const notes: string[] = [];
  const cands = new Map<string, Candidate>();
  const endpoints = new Map<string, SurfaceEndpoint>();
  const templates = new Set<string>();
  const forms: SurfaceForm[] = [];
  const formKeys = new Set<string>();
  const scripts = new Set<string>();
  const tech = new Set<string>();
  const left = () => deadline - Date.now();
  const add = (url: string, src: SurfaceSource, linked = false) => {
    if (!inScope(url, scope)) return;
    const u = new URL(url);
    if (ASSET.test(u.pathname)) return;
    const key = canonicalUrl(url);
    const c = cands.get(key) ?? { url, sources: new Set<SurfaceSource>(), linked: false };
    c.sources.add(src);
    c.linked ||= linked;
    cands.set(key, c);
  };
  const addEndpoint = (method: string, url: string, src: SurfaceSource) => {
    const key = `${method} ${canonicalUrl(url)}`;
    const e = endpoints.get(key) ?? { method, url, sources: [] };
    if (!e.sources.includes(src)) e.sources.push(src);
    endpoints.set(key, e);
  };
  const addForm = (page: string, f: Omit<SurfaceForm, "page">) => {
    const key = `${f.method} ${canonicalUrl(f.action)} ${f.fields.join(",")}`;
    if (formKeys.has(key) || forms.length >= 150) return;
    formKeys.add(key);
    forms.push({ page, ...f });
  };
  const get = (url: string, keep = 0) => s.probe(url, { credentials, keepBody: keep, asPage: true, timeoutMs: 8000 });

  s.say("Recon: mapping the application before testing (links, sitemaps, robots.txt, the app's JavaScript, API descriptions and common hidden paths; read-only).");

  // 1. The page the run starts on, as the browser shows it (rendered, so links a script adds are seen too).
  try {
    const info = await s.read();
    add(s.currentUrl, "link", true);
    for (const l of info.raw.links) add(l.href, "link", true);
    const html = await s.evaluate<string>("document.documentElement.outerHTML.slice(0, 300000)").catch(() => "");
    const parsed = parseHtml(html, s.currentUrl);
    for (const sc of parsed.scripts) if (inScope(sc, scope)) scripts.add(sc);
    for (const f of parsed.forms) addForm(canonicalUrl(s.currentUrl), f);
  } catch (e) {
    notes.push(`The start page could not be read (${(e as Error).message}).`);
  }

  // 2. Per origin in scope: how it answers "not found", its technology, robots.txt and sitemaps.
  const baselines = new Map<string, Baseline>();
  const origins = [...new Set(scope.map((e) => parseScopeEntry(e)).filter((e) => !!e).map((e) => `${e!.protocol}//${e!.host}${e!.port ? ":" + e!.port : ""}`))];
  for (const origin of origins.slice(0, 4)) {
    if (left() < 4000) break;
    const nowhere = `${origin}/gqat-recon-${Math.random().toString(36).slice(2, 10)}-not-here`;
    const b = await s.probe(nowhere, { credentials, timeoutMs: 8000 });
    if (b.status) baselines.set(origin, { status: b.status, size: b.size, finalUrl: b.finalUrl });
    if (b.status >= 200 && b.status < 300) notes.push(`${origin} answers 200 even for pages that do not exist (a "soft 404"). Recon compares every page with that answer, so missing pages are not counted as live.`);
    const root = await get(origin + "/", 120000);
    for (const t of fingerprint(root.headers, root.body)) tech.add(t);
    if (root.body) {
      const parsed = parseHtml(root.body, origin + "/");
      for (const l of parsed.links) add(l, "link", true);
      for (const sc of parsed.scripts) if (inScope(sc, scope)) scripts.add(sc);
    }
    const robots = await get(origin + "/robots.txt", 50000);
    const sitemapUrls = [origin + "/sitemap.xml"];
    if (robots.status === 200 && !/^\s*</.test(robots.body)) {
      const rp = robotsPaths(robots.body);
      for (const p of rp.paths) add(origin + p, "robots");
      sitemapUrls.unshift(...rp.sitemaps);
    }
    const seenMaps = new Set<string>();
    while (sitemapUrls.length && seenMaps.size < MAX_SITEMAPS && left() > 4000) {
      const sm = sitemapUrls.shift()!;
      if (seenMaps.has(sm) || !inScope(sm, scope)) continue;
      seenMaps.add(sm);
      const r = await get(sm, 300000);
      if (r.status !== 200 || !/<(urlset|sitemapindex)\b/i.test(r.body)) continue;
      const parsed = parseSitemap(r.body);
      for (const u of parsed.urls.slice(0, 500)) add(u, "sitemap");
      sitemapUrls.push(...parsed.sitemaps);
    }
  }

  // 3. Follow links through the raw HTML of the pages found so far (breadth first, no clicking).
  const fetched = new Set<string>();
  const htmlBudgetEnd = Date.now() + left() * 0.35;
  for (let round = 0; round < 4 && Date.now() < htmlBudgetEnd; round++) {
    const batch = [...cands.values()].filter((c) => !fetched.has(canonicalUrl(c.url)));
    if (!batch.length) break;
    for (const c of batch) {
      if (fetched.size >= MAX_HTML_PAGES || Date.now() >= htmlBudgetEnd) break;
      const key = canonicalUrl(c.url);
      fetched.add(key);
      const r = await get(c.url, 200000);
      (c as Candidate & { probe?: ProbeResult }).probe = r;
      if (!r.status || !/html/i.test(r.headers["content-type"] ?? "") || !r.body) continue;
      const parsed = parseHtml(r.body, r.finalUrl || c.url);
      for (const l of parsed.links) add(l, "link", true);
      for (const sc of parsed.scripts) if (inScope(sc, scope)) scripts.add(sc);
      for (const f of parsed.forms) addForm(key, f);
      if (parsed.title) (c as Candidate & { title?: string }).title = parsed.title;
    }
  }

  // 4. The application's own JavaScript: routes (single-page apps) and API endpoints.
  let readScripts = 0;
  for (const sc of [...scripts].slice(0, MAX_SCRIPTS)) {
    if (left() < 6000) break;
    const r = await s.probe(sc, { credentials, keepBody: 300000, timeoutMs: 10000 });
    if (r.status !== 200 || !r.body) continue;
    readScripts++;
    const found = extractFromScript(r.body, sc, scope);
    for (const p of found.pages) add(p, "script");
    for (const e of found.endpoints) addEndpoint("GET", e, "script");
    for (const t of found.templates) if (templates.size < 200) templates.add(t);
  }

  // 5. API descriptions and common hidden paths.
  for (const origin of origins.slice(0, 4)) {
    for (const p of OPENAPI_PATHS) {
      if (left() < 5000) break;
      const r = await s.probe(origin + p, { credentials, keepBody: 300000, timeoutMs: 8000 });
      if (r.status !== 200 || !/^\s*\{/.test(r.body)) continue;
      const ops = parseOpenApi(r.body, origin + "/");
      if (!ops.length) continue;
      notes.push(`API description found at ${shortUrl(origin + p)}: ${ops.length} operations.`);
      addEndpoint("GET", origin + p, "openapi");
      for (const op of ops) {
        if (op.template) templates.add(`${op.method} ${new URL(op.url).pathname}`);
        else addEndpoint(op.method, op.url, "openapi");
      }
      break;
    }
    for (const p of COMMON_PATHS) add(origin + p, "common-path");
  }
  for (const r of s.endpoints.values()) addEndpoint(r.method, r.url, "network");

  // 6. Check every candidate not fetched yet with one GET: live, behind sign-in, forbidden, missing or broken.
  const pages: SurfacePage[] = [];
  let checks = 0;
  for (const c of cands.values()) {
    const key = canonicalUrl(c.url);
    let r = (c as Candidate & { probe?: ProbeResult }).probe;
    if (!r && checks < MAX_CHECKS && left() > 1500) {
      checks++;
      r = await get(c.url);
    }
    const origin = new URL(c.url).origin;
    const status: SurfaceStatus = r ? classify(r, c.url, baselines.get(origin)) : "unchecked";
    pages.push({ url: key, sources: [...c.sources], status, httpStatus: r?.status || undefined, linked: c.linked, title: (c as Candidate & { title?: string }).title });
  }
  // A page behind sign-in for this run: with a test account it may also be checked signed out.
  if (signedIn) {
    for (const p of pages) {
      if (p.status !== "live" || left() < 1500 || checks >= MAX_CHECKS) continue;
      checks++;
      const anon = await s.probe(p.url, { credentials: "omit", asPage: true, timeoutMs: 8000 });
      p.anonymous = classify(anon, p.url, baselines.get(new URL(p.url).origin));
    }
  }
  // Endpoints found by reading code: does a GET answer? (POST/PUT/DELETE are listed, never sent.)
  for (const e of endpoints.values()) {
    if (e.method !== "GET" || e.sources.includes("network") || left() < 1500 || checks >= MAX_CHECKS) continue;
    checks++;
    const r = await s.probe(e.url, { credentials, timeoutMs: 8000 });
    e.httpStatus = r.status || undefined;
    e.status = classify(r, e.url, baselines.get(new URL(e.url).origin));
  }

  const notFound = pages.filter((p) => p.status === "not-found").length;
  const mapPages = pages
    .filter((p) => p.status !== "not-found" || p.linked)
    .sort((a, b) => STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) || Number(a.linked) - Number(b.linked) || a.url.localeCompare(b.url));
  const live = mapPages.filter((p) => p.status === "live");
  const hidden = live.filter((p) => !p.linked);
  const unchecked = pages.filter((p) => p.status === "unchecked").length;
  if (unchecked) notes.push(`${unchecked} candidate page${unchecked === 1 ? " was" : "s were"} not checked before recon's time ran out. They are listed as "unchecked" and the test modes may still reach them.`);
  if (!readScripts && scripts.size) notes.push("The application's JavaScript files could not be read, so routes inside a single-page app may be missing from the map.");

  // Feed the test modes: hidden pages first (nothing else would reach them), then the rest of the live pages.
  for (const p of [...hidden, ...live.filter((p) => p.linked), ...mapPages.filter((p) => p.status === "needs-sign-in" && signedIn)]) s.enqueue(p.url, { page: "the application map", text: shortUrl(p.url) });
  // Endpoints recon found answering a GET join the ones the app was seen calling, so API mode tests them too.
  for (const e of endpoints.values()) {
    if (e.method === "GET" && e.status === "live" && !e.sources.includes("network") && s.endpoints.size < 400) {
      const rec = { method: "GET", url: e.url };
      const k = endpointKey(rec);
      if (!s.endpoints.has(k)) s.endpoints.set(k, { ...rec, page: canonicalUrl(s.currentUrl) });
    }
  }

  const map: SurfaceMap = {
    builtAt: new Date().toISOString(),
    seconds: Math.round((Date.now() - t0) / 1000),
    signedIn,
    pages: mapPages.slice(0, 600),
    endpoints: [...endpoints.values()].sort((a, b) => a.url.localeCompare(b.url) || a.method.localeCompare(b.method)).slice(0, 400),
    templates: [...templates].sort().slice(0, 200),
    forms: forms.slice(0, 150),
    tech: [...tech],
    notes,
    counts: {
      pages: mapPages.length,
      live: live.length,
      hidden: hidden.length,
      needsSignIn: mapPages.filter((p) => p.status === "needs-sign-in").length,
      forbidden: mapPages.filter((p) => p.status === "forbidden").length,
      broken: mapPages.filter((p) => p.status === "error").length,
      notFound,
      endpoints: endpoints.size,
      forms: forms.length,
      scriptsRead: readScripts,
    },
  };
  const c = map.counts;
  s.say(
    `Recon done in ${map.seconds} s: ${c.live} live page${c.live === 1 ? "" : "s"} (${c.hidden} not linked from anywhere), ${c.needsSignIn} behind sign-in, ${c.forbidden} forbidden, ${c.broken} broken, ${c.endpoints} API endpoint${c.endpoints === 1 ? "" : "s"}, ${c.forms} form${c.forms === 1 ? "" : "s"}${map.tech.length ? `. Technology: ${map.tech.join(", ")}` : ""}.`,
  );
  return map;
}

const STATUS_ORDER: SurfaceStatus[] = ["live", "needs-sign-in", "forbidden", "error", "redirect", "unchecked", "skipped", "not-found"];
