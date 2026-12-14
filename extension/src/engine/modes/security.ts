// Security (VAPT) and input validation: checks 15 and 16. Proof-of-presence only, strictly within the safety rules
// of ARCHITECTURE.md: in-scope GET probes with harmless markers or a single quote, a fixed list of at most 12
// sensitive paths whose content is judged in the page and never stored, open-redirect probes only on redirect-named
// parameters (observed, never followed off-site), a CORS check with a foreign Origin, TRACE and form payloads only
// at "standard" or above, at most 4 probe requests per second.
import type { Severity } from "../../shared/types.ts";
import type { RawField, RawForm } from "../digest.ts";
import { analyzeSecurityHeaders, isLocalHost, isSessionLikeCookie } from "../headers.ts";
import { fieldKind, validValue } from "../inputs.ts";
import { classifyOutcome } from "../outcome.ts";
import { looksLikeSignIn, servesData } from "./api.ts";
import { AUDIT_SNAPSHOT, type PageSnap } from "../pagesnap.ts";
import { corsVerdict, formPayloads, humanSize, isSoft404, JWT_VALUE, LISTING_DIRS, LISTING_SIGNATURE, NUMBER_PAYLOADS, paramNames, redactUrl, REDIRECT_PARAM, SENSITIVE_FILES, sensitiveParams, sqlErrorIn, STORAGE_KEY, traceEchoes, withParam, xssMarker } from "../probes.ts";
import { canonicalUrl, inScope, scopeRoot } from "../scope.ts";
import { validateAction } from "../brain.ts";
import { SecCtx } from "../security/context.ts";
import { runSecTests } from "../security/run.ts";
import { fieldName, fieldTargets, type Session, shortUrl, StopError } from "../session.ts";
import { listUrls } from "../siteaudit.ts";
import { bodyText, knownPages } from "./common.ts";
import { login } from "../login.ts";

const PROBE_ORIGIN = "https://netras-cors-probe.example";
const OFFSITE = "https://example.org/";
const MAX_PARAM_PROBES = 24;
const ACCOUNTISH = /\/(account|profile|me|user|users|admin|settings|orders|billing)(\/|$|\?|\.)/i;

type Ctx = { s: Session; root: string; snaps: PageSnap[] };

export async function runSecurity(s: Session, deadline: number): Promise<void> {
  const root = scopeRoot(s.cfg.scope);
  if (!root) return;
  const start = Date.now();
  const span = deadline - start;
  const signedIn = await signIn(s);
  // The full level is for the owner's own test environments, so it looks at more of the site.
  const deep = s.cfg.safety === "full";
  // With an AI brain, let it lead GQAT to the pages that take input first, so the probes have more to test. When
  // recon has already mapped the site, that map is the list of pages: the probe time is not spent finding them again.
  const mapped = (s.map?.counts.live ?? 0) >= 5;
  if (s.usesAi && !mapped) await aiDiscover(s, start + span * 0.12);
  else if (s.usesAi) s.say(`Security: working from the application map (${s.map!.counts.live} live pages), so the AI brain's page discovery is skipped.`);
  const crawled = Date.now();
  const pages = await knownPages(s, deep ? 40 : 10, crawled + span * 0.1);
  // The snapshots keep their share of the time even when discovery ran first.
  const snaps = await snapshots(s, pages, Math.max(start + span * 0.25, crawled + span * 0.13), deep ? 40 : 15);
  const c: Ctx = { s, root, snaps };
  // Reserve a share of the mode's budget for the WSTG deep-security suite (security/tests/*); the built-in v1.1
  // VAPT checks and form payloads run before it, up to `builtinDeadline`.
  const regBudget = Math.max(0, Math.min(span * 0.6, span - 4000));
  const builtinDeadline = deadline - regBudget;
  const vapt: [string, (c: Ctx, until: number) => Promise<void>, number][] = [
    ["passive checks", passive, 0.2],
    ["sensitive files and directory listings", files, 1],
    ["query parameters (reflected XSS, SQL errors)", params, 1.5],
    ["open redirects", openRedirects, 0.6],
    ["CORS", cors, 0.4],
    ["TRACE", trace, 0.2],
    ["API without credentials", apiNoAuth, 0.3],
  ];
  const formsWeight = s.cfg.safety === "safe" ? 0 : 3;
  const skipped: string[] = [];
  for (let i = 0; i < vapt.length; i++) {
    const [name, fn, weight] = vapt[i]!;
    s.check();
    const left = builtinDeadline - Date.now();
    if (left < 1500) {
      skipped.push(name);
      continue;
    }
    const rest = vapt.slice(i).reduce((a, x) => a + x[2], 0) + formsWeight;
    try {
      s.trail = [];
      await fn(c, Date.now() + Math.max(1500, left * (weight / rest)));
    } catch (e) {
      if (e instanceof StopError || s.stoppedFlag) throw e;
      s.say(`Security: ${name} hit a problem and moved on: ${(e as Error).message}`);
      skipped.push(name);
    }
  }
  if (skipped.length) s.partialCheck("vapt", `Not completed in the time budget: ${skipped.join(", ")}.`);
  else s.markCheck("vapt");
  if (s.cfg.safety === "safe") {
    s.partialCheck("input-validation","At the safe level only GET forms and query parameters were probed. POST forms were not submitted.");
  } else if (builtinDeadline - Date.now() > 3000) {
    try {
      await forms(c, builtinDeadline);
      s.markCheck("input-validation");
    } catch (e) {
      if (e instanceof StopError || s.stoppedFlag) throw e;
      s.say(`Security: form payloads hit a problem: ${(e as Error).message}`);
    }
  } else s.noteCheck("input-validation", "Form payloads were not submitted: the security mode ran out of time.");
  // The WSTG deep-security suite (security/tests/*), with the reserved budget.
  if (deadline - Date.now() > 1500) {
    try {
      if (signedIn) await signIn(s);
      await runSecTests(new SecCtx(s, root, snaps), deadline);
    } catch (e) {
      if (e instanceof StopError || s.stoppedFlag) throw e;
      s.say(`Security: the WSTG test suite hit a problem: ${(e as Error).message}`);
    }
  }
  s.trailPrefix = [];
  await s.ensureInScope();
}

const DISCOVER_GOAL =
  "Security mode, discovery only: reach the in-scope pages that take input and are worth probing (search boxes, forms, " +
  "pages with query parameters, login, sign-up, password reset, account, profile, admin, upload and API-backed pages). " +
  "Follow links or navigate; do not type, select or submit anything: the probes do that afterwards. Return done when " +
  "no unvisited page of that kind is left.";
/** At most this many brain-chosen steps: discovery is a head start for the probes, not a crawl. */
const DISCOVER_STEPS = 15;

/**
 * Lets the AI brain steer GQAT to input-bearing pages before the probes run, so they test more of the site
 * than a plain link crawl reaches. Only moves around: following a link, opening an in-scope address, going back.
 * Typing and submitting stay with the probes, which are paced and stop at proof; every step the brain proposes is
 * checked against the scope and the safety rules first.
 */
async function aiDiscover(s: Session, until: number): Promise<void> {
  const before = s.pages.size;
  const seen = new Set<string>(s.pages);
  let idle = 0;
  for (let step = 0; step < DISCOVER_STEPS && idle < 3 && Date.now() < until - 2000; step++) {
    s.check();
    await s.ensureInScope();
    const info = await s.read();
    const d = await s.decide(info, DISCOVER_GOAL, until);
    const a = d.action;
    if (a.kind === "done") break;
    const link = a.kind === "click" ? info.digest.controls.find((c) => c.id === a.target) : undefined;
    // Moving only: a click must be on a link (a button may submit a form), and nothing is typed or submitted.
    const moves = a.kind === "navigate" || a.kind === "back" || (a.kind === "click" && !!link?.href && !/^javascript:/i.test(link.href));
    const invalid = moves ? validateAction(a, info.digest, s.cfg.scope) : `${a.kind} is left to the probes`;
    if (invalid) {
      idle++;
      continue;
    }
    s.trail = [`Open ${s.currentUrl}`];
    const outcome = await s.perform(a, info);
    await s.settle(1500);
    if (!inScope(s.currentUrl, s.cfg.scope)) await s.ensureInScope();
    else await s.arrive();
    const now = canonicalUrl(s.currentUrl);
    if (seen.has(now)) idle++;
    else {
      idle = 0;
      seen.add(now);
    }
    s.say(`Security (AI): ${d.reason} → ${outcome}`);
  }
  const found = s.pages.size - before;
  s.say(`Security: the AI brain led GQAT to ${found} more page${found === 1 ? "" : "s"} to test.`);
}

/**
 * Signs in with the first test account so the checks see the pages behind the login, not just the login page. A login
 * page that redirects elsewhere means the session is still signed in. Returns true when the run is signed in.
 */
async function signIn(s: Session): Promise<boolean> {
  const acct = s.cfg.accounts[0];
  if (!acct) {
    s.noteCheck("vapt", "No test account was configured, so only pages visible without signing in were tested.");
    return false;
  }
  // The run signs in before the modes start; sign in here only if that did not happen or the session was lost.
  const ok = !!s.signedInAs || (await login(s, acct));
  if (ok) s.trailPrefix = s.signInSteps();
  else s.noteCheck("vapt", `Signing in as "${acct.role}" did not work, so only pages visible without signing in were tested.`);
  return ok;
}

async function snapshots(s: Session, pages: string[], until: number, max: number): Promise<PageSnap[]> {
  const out = new Map<string, PageSnap>();
  for (const [k, v] of s.snapshots) out.set(k, v as PageSnap);
  const byPath = new Set([...out.keys()].map((u) => new URL(u).pathname));
  for (const p of pages) {
    if (out.size >= max || Date.now() > until) break;
    const path = new URL(p).pathname;
    if (byPath.has(path) || (s.docs.get(canonicalUrl(p))?.status ?? 200) >= 400) continue;
    byPath.add(path);
    if (!(await s.navigate(p))) continue;
    const snap = await s.call(AUDIT_SNAPSHOT, STORAGE_KEY, JWT_VALUE).catch(() => null);
    if (snap && inScope(snap.url, s.cfg.scope)) {
      out.set(canonicalUrl(snap.url), snap);
      s.snapshots.set(canonicalUrl(snap.url), snap);
    }
  }
  return [...out.values()];
}

/** Every in-scope URL the run has seen: pages, links found, documents and GET endpoints. */
function knownUrls(s: Session): string[] {
  const all = new Set<string>([...s.pages, ...s.seenUrls, ...s.docs.keys()]);
  for (const e of s.endpoints.values()) if (e.method === "GET") all.add(e.url);
  return [...all].filter((u) => inScope(u, s.cfg.scope) && !/data-nsp/i.test(safeDecode(u)));
}

function safeDecode(u: string): string {
  try {
    return decodeURIComponent(u);
  } catch {
    return u;
  }
}

// ---------- passive: clickjacking, forms, storage, URLs ----------

async function passive(c: Ctx): Promise<void> {
  const { s, root, snaps } = c;
  const https = /^https:/i.test(root);
  // Clickjacking: interactive pages that any site may frame.
  const framable = snaps.filter((p) => {
    const doc = s.docs.get(canonicalUrl(p.url));
    return doc && doc.status < 400 && (p.forms.length > 0 || p.buttons > 0) && analyzeSecurityHeaders(doc.headers, { https }).some((i) => i.kind === "missing-frame-protection");
  });
  if (framable.length) {
    const first = canonicalUrl(framable[0]!.url);
    s.addFinding({
      severity: "major",
      kind: "clickjacking",
      title: `${framable.length} page(s) with forms or buttons can be framed by any site (clickjacking)`,
      detail: `These pages have forms or buttons but send neither X-Frame-Options nor a CSP frame-ancestors directive, so another site can load them invisibly in a frame and trick users into clicking: ${listUrls(framable.map((p) => shortUrl(p.url)), 8)}.`,
      url: first,
      steps: [`Create a local HTML file containing <iframe src="${first}" width="800" height="600"></iframe>`, "Open that file in the browser", `Observe that ${shortUrl(first)} loads inside the frame (a protected page would refuse to be framed)`],
      screenshot: false,
    });
  }
  // Forms.
  const cookies = await s.cookiesFor([root, ...snaps.map((p) => p.url)]);
  const sessionCookies = cookies.filter((ck) => isSessionLikeCookie(ck.name));
  const laxOrStrict = sessionCookies.length > 0 && sessionCookies.every((ck) => /^(lax|strict)$/i.test(ck.sameSite ?? ""));
  const autocomplete: string[] = [];
  for (const p of snaps) {
    const page = canonicalUrl(p.url);
    const pageHttp = /^http:/i.test(p.url) && !isLocalHost(new URL(p.url).hostname);
    for (const f of p.forms) {
      const name = f.label || "form";
      if ((https && /^http:\/\//i.test(f.action)) || (pageHttp && f.hasPassword)) {
        s.addFinding({
          severity: "major",
          kind: "insecure-form-action",
          title: `Form "${name}" on ${shortUrl(page)} sends data over plain HTTP`,
          detail: /^http:\/\//i.test(f.action) && https ? `The form posts to ${f.action}, an unencrypted address, from a secure page.` : `The form has a password field on a page served over plain HTTP (${p.url}).`,
          url: page,
          steps: [`Open ${page}`, `Open DevTools → Elements and inspect the form "${name}"`, `Observe its action is ${f.action}${f.hasPassword ? " and it contains a password field" : ""}`],
          screenshot: false,
        });
      }
      if (f.hasPassword && f.passwordAutocomplete.some((a) => a === null)) autocomplete.push(page);
      const stateChanging = f.method === "post" && inScope(f.action, s.cfg.scope) && !f.hasPassword;
      const hasToken = f.hiddenNames.some((n) => /csrf|xsrf|token|authenticity|nonce|requestverification/i.test(n));
      if (stateChanging && !hasToken && sessionCookies.length && !laxOrStrict) {
        s.addFinding({
          severity: "minor",
          kind: "missing-csrf-token",
          title: `Form "${name}" on ${shortUrl(page)} has no CSRF token`,
          detail: `The POST form (action ${shortUrl(f.action)}) has no hidden anti-CSRF token field (hidden fields: ${f.hiddenNames.join(", ") || "none"}) and the session cookie(s) ${sessionCookies.map((ck) => `${ck.name} (SameSite ${ck.sameSite || "not set"})`).join(", ")} are not SameSite=Lax/Strict, so another site could submit it on a signed-in user's behalf.`,
          url: page,
          steps: [`Open ${page}`, `Open DevTools → Elements and inspect the form "${name}"`, "Observe there is no hidden input named like csrf/_token, and DevTools → Application → Cookies shows no SameSite=Lax/Strict on the session cookie"],
          screenshot: false,
        });
      }
    }
  }
  if (autocomplete.length) {
    const first = autocomplete[0]!;
    s.addFinding({ severity: "info", kind: "password-autocomplete", title: `Password field without an autocomplete attribute on ${autocomplete.length} page(s)`, detail: `Password fields should say autocomplete="current-password" or "new-password" so password managers fill them correctly and never suggest them elsewhere: ${listUrls([...new Set(autocomplete)].map(shortUrl))}.`, url: first, steps: [`Open ${first}`, "Inspect the password field in DevTools → Elements", "Observe it has no autocomplete attribute"], screenshot: false });
  }
  // Credentials in browser storage (key names only; values never leave the page).
  const keys = new Map<string, { store: string; reason: string; page: string }>();
  for (const p of snaps) for (const st of p.storage) if (!keys.has(`${st.store}|${st.key}`)) keys.set(`${st.store}|${st.key}`, { store: st.store, reason: st.reason, page: canonicalUrl(p.url) });
  for (const [k, v] of keys) {
    const key = k.split("|").slice(1).join("|");
    s.addFinding({
      severity: "major",
      kind: "token-in-storage",
      title: `Credential kept in ${v.store}: key "${key}"`,
      detail: `The site stores an entry "${key}" in ${v.store} that ${v.reason} (first seen on ${shortUrl(v.page)}). Any script running on the page, including injected ones, can read it. The value is not shown in this report.`,
      url: v.page,
      steps: [`Open ${v.page}`, `Open DevTools → Application → ${v.store === "localStorage" ? "Local storage" : "Session storage"} → ${new URL(v.page).origin}`, `Observe the key "${key}"`],
      screenshot: false,
    });
  }
  // Sensitive values in URLs (redacted).
  const byParam = new Map<string, string[]>();
  for (const u of knownUrls(s)) for (const p of sensitiveParams(u)) byParam.set(p, [...(byParam.get(p) ?? []), redactUrl(u)]);
  for (const [p, urls] of byParam) {
    const sev: Severity = /pass|pwd|secret|cvv|card/i.test(p) ? "major" : "minor";
    s.addFinding({
      severity: sev,
      kind: "sensitive-data-in-url",
      title: `Sensitive value in a URL: parameter "${p}" (${shortUrl(urls[0]!).split("?")[0]})`,
      detail: `The site puts a "${p}" value in the address (${listUrls([...new Set(urls)].slice(0, 4))}). URLs end up in browser history, server logs and Referer headers sent to other sites. Values are redacted here.`,
      url: urls[0]!.replace(/\[redacted\]/g, "x"),
      steps: [`Open ${urls[0]}`, `Observe the "${p}" value in the address bar (and in DevTools → Network → Headers → Referer of later requests)`],
      screenshot: false,
    });
  }
}

// ---------- sensitive files and directory listings ----------

async function files(c: Ctx, until: number): Promise<void> {
  const { s, root } = c;
  const base = await s.probe(new URL(`/nsp-${Math.random().toString(36).slice(2, 8)}-not-here.txt`, root).toString(), { redirect: "manual" });
  const baseline = base.status ? { status: base.status, size: base.size, type: base.headers["content-type"] ?? "" } : null;
  let checked = 0;
  for (const f of SENSITIVE_FILES) {
    if (Date.now() > until) break;
    const url = new URL(f.path, root).toString();
    const r = await s.probe(url, { redirect: "manual", signature: f.signature });
    checked++;
    const type = r.headers["content-type"] ?? "";
    if (r.status === 200 && r.sig && !isSoft404({ status: r.status, size: r.size, type }, baseline)) {
      s.addFinding({
        severity: f.severity,
        kind: "exposed-sensitive-file",
        title: `Sensitive file is publicly readable: ${f.path}`,
        detail: `${url} answers HTTP 200 (${humanSize(r.size)}, ${type || "no content type"}) and its start matches a ${f.what}. Its content was not stored or copied into this report.`,
        url,
        steps: [`Open ${url} (do not share what it shows)`, `Observe that the file is served (HTTP 200) instead of "404 Not Found" or "403 Forbidden"`],
        screenshot: false,
      });
    }
  }
  for (const d of LISTING_DIRS) {
    if (Date.now() > until) break;
    const url = new URL(d, root).toString();
    const r = await s.probe(url, { redirect: "follow", signature: LISTING_SIGNATURE });
    if (r.status === 200 && r.sig) {
      s.addFinding({
        severity: "major",
        kind: "directory-listing",
        title: `Directory listing is enabled at ${d}`,
        detail: `${url} answers HTTP 200 with an automatic "Index of ${d}" page that lists the folder's files (${humanSize(r.size)}). Anyone can browse and download what is there. The listing was not copied into this report.`,
        url,
        steps: [`Open ${url}`, `Observe the "Index of ${d}" page listing files`],
        screenshot: false,
      });
    }
  }
  s.noteCheck("vapt", `Sensitive paths probed: ${checked} of ${SENSITIVE_FILES.length} (content judged in the page, never stored).`);
}

// ---------- query parameters: reflected XSS, SQL errors, server errors ----------

type ParamTarget = { url: string; param: string; via: string };

function paramTargets(c: Ctx): ParamTarget[] {
  const { s, snaps } = c;
  const seen = new Set<string>();
  const out: ParamTarget[] = [];
  const add = (url: string, param: string, via: string) => {
    let key: string;
    try {
      const u = new URL(url);
      key = `${u.origin}${u.pathname}|${param}`;
    } catch {
      return;
    }
    if (seen.has(key) || !inScope(url, s.cfg.scope) || REDIRECT_PARAM.test(param)) return;
    if (s.riskyUrl(url)) return;
    seen.add(key);
    out.push({ url, param, via });
  };
  // GET forms first: they are the inputs users type into.
  for (const p of snaps) for (const f of p.forms) if (f.method === "get" && !f.hasPassword) for (const n of f.names) add(withParam(f.action, n, "test"), n, `the GET form "${f.label || "form"}" on ${shortUrl(p.url)}`);
  for (const u of knownUrls(s)) for (const n of paramNames(u).slice(0, 4)) add(u, n, "a link on the site");
  return out;
}

async function params(c: Ctx, until: number): Promise<void> {
  const { s } = c;
  const targets = paramTargets(c).slice(0, s.cfg.safety === "full" ? MAX_PARAM_PROBES * 2 : MAX_PARAM_PROBES);
  let done = 0;
  for (const t of targets) {
    if (Date.now() > until) break;
    const path = new URL(t.url).pathname;
    // 1. Harmless markup marker: does it come back as live HTML?
    const id = Math.random().toString(36).slice(2, 8);
    const xssUrl = withParam(t.url, t.param, xssMarker(id));
    const r1 = await s.probe(xssUrl, { marker: id, credentials: "same-origin" });
    const shownXss = redactUrl(xssUrl);
    if (r1.marker) {
      s.addFinding({
        severity: "critical",
        kind: "reflected-xss",
        title: `Reflected XSS: parameter "${t.param}" on ${path} is echoed unescaped`,
        detail: `The value of "${t.param}" (from ${t.via}) is written into the page as HTML without escaping: the harmless marker <b data-nsp=${id}> came back as a real element in the HTTP ${r1.status} response. An attacker can send a link that runs their script in the victim's session.`,
        url: shownXss,
        steps: [`Open ${shownXss}`, `Observe the word "nsp" appears in bold: DevTools → Elements shows a <b data-nsp="${id}"> element created from the address (the input was not escaped)`],
      });
    } else if (r1.status >= 500) serverError(s, t, shownXss, r1.status, "harmless HTML markup");
    // 2. A single quote: database error text?
    const orig = (() => {
      try {
        return new URL(t.url).searchParams.get(t.param) ?? "";
      } catch {
        return "";
      }
    })();
    const sqlUrl = withParam(t.url, t.param, `${orig || "1"}'`);
    const r2 = await s.probe(sqlUrl, { keepBody: 50000, credentials: "same-origin" });
    const sql = sqlErrorIn(r2.body);
    const shownSql = redactUrl(sqlUrl);
    if (sql) {
      s.addFinding({
        severity: "major",
        kind: "sql-error-disclosure",
        title: `Database error shown when parameter "${t.param}" on ${path} contains a quote`,
        detail: `Adding a single quote to "${t.param}" makes the server answer HTTP ${r2.status} with a database error message ("${sql}"). That reveals the query is built from user input, a strong sign of SQL injection.`,
        url: shownSql,
        steps: [`Open ${shownSql}`, `Observe the error text "${sql}" in the page`],
        screenshot: false,
      });
    } else if (r2.status >= 500) serverError(s, t, shownSql, r2.status, "a single quote (')");
    done++;
  }
  // GET forms also get the long and path-traversal payloads (input validation at every level).
  for (const t of targets.filter((x) => x.via.startsWith("the GET form")).slice(0, 4)) {
    if (Date.now() > until) break;
    for (const p of formPayloads("x").filter((x) => x.kind === "long" || x.kind === "traversal")) {
      const url = withParam(t.url, t.param, p.kind === "long" ? p.value.slice(0, 2000) : p.value);
      const r = await s.probe(url, { credentials: "same-origin" });
      if (r.status >= 500) serverError(s, t, redactUrl(url), r.status, p.name);
    }
  }
  s.noteCheck("vapt", `Query parameters probed with a harmless marker and a single quote: ${done} of ${paramTargets(c).length}.`);
}

function serverError(s: Session, t: ParamTarget, url: string, status: number, what: string): void {
  const path = new URL(t.url).pathname;
  s.addFinding({
    severity: "major",
    kind: "input-server-error",
    title: `Server error (HTTP ${status}) when "${t.param}" on ${path} contains ${what.replace(/\s*\(.*\)$/, "")}`,
    detail: `Putting ${what} into the "${t.param}" parameter (from ${t.via}) makes the server fail with HTTP ${status} instead of rejecting the input politely.`,
    url,
    steps: [`Open ${url.length > 300 ? url.slice(0, 300) + "…" : url}`, `Observe the HTTP ${status} error`],
    screenshot: false,
  });
}

// ---------- open redirects ----------

async function openRedirects(c: Ctx, until: number): Promise<void> {
  const { s, root } = c;
  const seen = new Set<string>();
  const targets: { url: string; param: string }[] = [];
  for (const u of knownUrls(s)) {
    for (const p of paramNames(u).filter((n) => REDIRECT_PARAM.test(n))) {
      const key = `${new URL(u).pathname}|${p}`;
      if (!seen.has(key) && !s.riskyUrl(u)) {
        seen.add(key);
        targets.push({ url: u, param: p });
      }
    }
  }
  for (const t of targets.slice(0, 6)) {
    if (Date.now() > until) break;
    const probe = withParam(t.url, t.param, OFFSITE);
    await s.pace();
    // Opened in the tab so server and script redirects both count; the off-site hop is blocked by the scope guard.
    const { w } = await s.capture(async () => {
      const loaded = s.waitFor("Page.loadEventFired", 8000).catch(() => null);
      const r = await s.send<{ errorText?: string }>("Page.navigate", { url: probe }).catch((e) => ({ errorText: (e as Error).message }));
      s.noteAction({ kind: "navigate", url: probe }, r.errorText ?? "ok");
      if (!r.errorText) await loaded;
      await s.settle(1500);
    });
    const red = s.redirects.get(probe);
    const shown = redactUrl(probe);
    const off = w.blocked.find((u) => u.startsWith(OFFSITE.slice(0, -1))) ?? (red && red.location.startsWith(OFFSITE.slice(0, -1)) ? red.location : undefined);
    if (off) {
      const path = new URL(t.url).pathname;
      s.addFinding({
        severity: "major",
        kind: "open-redirect",
        title: `Open redirect: ${path}?${t.param}= sends visitors to any website`,
        detail: `Opening ${shown} ${red ? `answers HTTP ${red.status} with Location: ${red.location}` : "makes the page navigate to " + off}. Attackers can use the site's trusted address to send people to a phishing page. (GQAT blocked the off-site hop, it never left the scope.)`,
        url: shown,
        steps: [`Open ${shown}`, `Observe the browser ends up on ${OFFSITE} (another website)`],
        screenshot: false,
      });
    }
    await s.ensureInScope(root);
  }
}

// ---------- CORS ----------

async function cors(c: Ctx, until: number): Promise<void> {
  const { s, root } = c;
  const eps = [...s.endpoints.values()].filter((e) => e.method === "GET" && inScope(e.url, s.cfg.scope));
  eps.sort((a, b) => Number(ACCOUNTISH.test(b.url)) - Number(ACCOUNTISH.test(a.url)));
  const targets = [...new Set([...eps.map((e) => e.url), root])].slice(0, 5);
  for (const url of targets) {
    if (Date.now() > until) break;
    const r = await s.probe(url, { origin: PROBE_ORIGIN, credentials: "same-origin" });
    if (!r.status) continue;
    const acao = r.headers["access-control-allow-origin"] ?? null;
    const acac = r.headers["access-control-allow-credentials"] ?? null;
    const v = corsVerdict(PROBE_ORIGIN, acao, acac, ACCOUNTISH.test(url));
    if (!v) continue;
    s.addFinding({
      severity: v.severity,
      kind: "cors-misconfig",
      title: `CORS misconfiguration: ${shortUrl(url)} ${v.severity === "critical" ? "trusts any website with credentials" : "is too permissive"}`,
      detail: `A request to ${url} with "Origin: ${PROBE_ORIGIN}" (a site that is not yours) got Access-Control-Allow-Origin: ${acao}${acac ? ` and Access-Control-Allow-Credentials: ${acac}` : ""}. The endpoint ${v.problem}, so any website a signed-in user visits can read its answers.`,
      url,
      steps: [`Run: curl -i -H "Origin: ${PROBE_ORIGIN}" "${url}"`, `Observe the response headers Access-Control-Allow-Origin: ${acao}${acac ? ` and Access-Control-Allow-Credentials: ${acac}` : ""}`],
      screenshot: false,
    });
  }
}

// ---------- TRACE ----------

async function trace(c: Ctx): Promise<void> {
  const { s, root } = c;
  if (s.cfg.safety === "safe") {
    s.noteCheck("vapt", "TRACE was not tested at the safe level.");
    return;
  }
  const r = await s.probe(root, { overrideMethod: "TRACE", keepBody: 4000 });
  if (r.status === 200 && traceEchoes(r.body, "X-Netras-Replay")) {
    s.addFinding({ severity: "minor", kind: "trace-enabled", title: `HTTP TRACE is enabled on ${new URL(root).host}`, detail: `A TRACE request to ${root} answered HTTP 200 and echoed the request back (including its headers). TRACE can help attackers read headers such as cookies (cross-site tracing).`, url: root, steps: [`Run: curl -i -X TRACE "${root}"`, "Observe HTTP 200 with the request echoed in the body"], screenshot: false });
  } else if (!r.status) s.noteCheck("vapt", `The TRACE request could not be sent (${r.error ?? "no answer"}).`);
}

// ---------- API without credentials (when the api mode did not run) ----------

async function apiNoAuth(c: Ctx, until: number): Promise<void> {
  const { s } = c;
  if (s.cfg.modes.includes("api")) return;
  for (const e of [...s.endpoints.values()].filter((x) => x.method === "GET" && ACCOUNTISH.test(x.url)).slice(0, 6)) {
    if (Date.now() > until) break;
    const r = await s.probe(e.url, { credentials: "omit", keepBody: 50000 });
    // A redirect (usually to sign-in) or a sign-in page means the endpoint did ask for credentials.
    if (r.status >= 200 && r.status < 300 && !r.redirected && !looksLikeSignIn(r.body) && servesData(e.url, r.body, r.headers["content-type"])) {
      const u = new URL(e.url);
      const ep = `GET ${u.pathname}${[...new Set(u.searchParams.keys())].length ? "?" + [...new Set(u.searchParams.keys())].join("&") : ""}`;
      s.addFinding({ severity: "info", kind: "api-no-auth", title: `API ${ep} answers without credentials`, detail: `The endpoint returned ${r.status} with cookies omitted. If it serves personal or account data it should require authentication.`, url: e.url, steps: [`Send GET ${shortUrl(e.url)} without cookies (for example: curl -i "${e.url}")`, `Observe HTTP ${r.status} with data.`], screenshot: false });
    }
  }
}

// ---------- form payloads (standard and full) ----------

type FormJob = { page: string; index: number; name: string; next: number };

async function forms(c: Ctx, deadline: number): Promise<void> {
  const { s, snaps } = c;
  const jobs: FormJob[] = [];
  for (const p of snaps) {
    if (!p.forms.some((f) => !f.hasPassword && f.fields > 0)) continue;
    const page = canonicalUrl(p.url);
    if (Date.now() > deadline - 3000 || jobs.length >= 8) break;
    if (!(await s.navigate(page))) continue;
    const info = await s.read();
    info.raw.forms.forEach((f, i) => {
      if (!f.fields.length || f.fields.some((x) => x.type === "password")) return;
      const sub = info.raw.controls.find((x) => x.id === f.submitId);
      const blocking = sub ? (info.riskyReasons.get(sub.id) ?? []).filter((r) => r !== "submit") : [];
      if (blocking.length) return;
      jobs.push({ page, index: i, name: f.heading || sub?.text || `form ${i + 1}`, next: 0 });
    });
  }
  s.say(`Security: ${jobs.length} form(s) get validation payloads: ${jobs.map((j) => `"${j.name}"`).join(", ") || "none"}.`);
  const payloads = formPayloads("");
  for (let round = 0; round < payloads.length; round++) {
    for (const job of jobs) {
      if (Date.now() > deadline - 2500) return;
      s.check();
      await attempt(s, job, round);
    }
  }
}

const TEXTY = new Set(["text", "search", "name", "username", "textarea", "url", "tel", "postcode"]);

async function attempt(s: Session, job: FormJob, round: number): Promise<void> {
  if (!(await s.navigate(job.page))) return;
  const info = await s.read();
  const form: RawForm | undefined = info.raw.forms[job.index];
  if (!form) return;
  const id = Math.random().toString(36).slice(2, 8);
  const payload = formPayloads(id)[round]!;
  const filled: RawField[] = [];
  const failuresBefore = s.typeFailures;
  for (const f of form.fields) {
    const kind = fieldKind(f);
    if (kind === "password" || kind === "file" || kind === "radio" || f.editable === false) continue;
    if (kind === "checkbox") {
      if (f.required || /agree|accept|terms|consent/i.test(f.label)) await s.setChecked(f, true);
      continue;
    }
    if (kind === "select") {
      const v = validValue("select", f);
      if (v) await s.selectOption(f, v);
      continue;
    }
    if (kind === "number") {
      await s.type(f, NUMBER_PAYLOADS[round % NUMBER_PAYLOADS.length]!);
      continue;
    }
    if (TEXTY.has(kind)) {
      await s.type(f, payload.value, `Type ${payload.name} into the ${fieldName(f)}`);
      filled.push(f);
    } else await s.type(f, validValue(kind, f));
  }
  if (!filled.length) return;
  // A field that did not take its value (no focus, or the page rewrote it) makes the attempt meaningless.
  if (s.typeFailures > failuresBefore) return;
  const formSel = `[data-netras-id="${form.id}"]`;
  const lengths = payload.kind === "long" ? await s.evaluate<Record<string, number>>(`(() => { const o = {}; for (const id of ${JSON.stringify(filled.map((f) => f.id))}) { const e = document.querySelector('[data-netras-id="' + id + '"]'); if (e) o[id] = (e.value || '').length; } return o; })()`).catch(() => ({}) as Record<string, number>) : {};
  const before = await bodyText(s);
  const urlBefore = s.currentUrl;
  const sub = info.raw.controls.find((x) => x.id === form.submitId);
  const { w } = await s.capture(async () => {
    if (!sub || !(await s.click(sub, false))) {
      s.step("Submit the form (press Enter)");
      await s.evaluate(`(() => { const f = document.querySelector('${formSel}'); if (f) { if (f.requestSubmit) f.requestSubmit(); else f.submit(); } })()`).catch(() => {});
    }
    await s.settle(4000);
  });
  if (w.blocked.length) return; // the safety net stopped the submission
  const live = await s.evaluate<boolean>(`!!document.querySelector('[data-nsp="${id}"]')`).catch(() => false);
  const nativeInvalid = await s.evaluate<boolean>(`(() => { const f = document.querySelector('${formSel}'); return !!f && !f.noValidate && !f.checkValidity(); })()`).catch(() => false);
  const after = await bodyText(s);
  const what = `${payload.name} in the ${filled.map((f) => fieldName(f)).slice(0, 2).join(" and ")}`;
  if (live) {
    s.addFinding({ focus: [`[data-nsp="${id}"]`, ...fieldTargets(filled[0]!)], label: "Typed text was run as page code here (security hole)", severity: "major", kind: "input-reflected-unescaped", title: `Form "${job.name}" shows typed input as live HTML (${fieldName(filled[0]!)})`, detail: `After submitting ${what} on ${shortUrl(job.page)}, the page contains the marker element <b data-nsp="${id}">: the input was inserted as HTML without escaping (cross-site scripting).`, expectation: `Observe the word "nsp" in bold on the page: DevTools → Elements shows <b data-nsp="${id}">.` });
  }
  const fivexx = w.statuses.find((x) => x >= 500);
  const sql = sqlErrorIn(after);
  if (fivexx || sql) {
    s.addFinding({ focus: [...fieldTargets(filled[0]!), formSel], severity: "major", kind: "input-server-error", title: `Form "${job.name}" causes a server error on ${payload.name}`, detail: `Submitting ${what} on ${shortUrl(job.page)} ${fivexx ? `made the server answer HTTP ${fivexx}` : ""}${fivexx && sql ? " and " : ""}${sql ? `showed a database error ("${sql}")` : ""}. The input should be rejected with a clear message instead.`, expectation: fivexx ? `Observe the HTTP ${fivexx} response in DevTools → Network.` : `Observe the error text "${sql}".` });
  }
  if (payload.kind === "long" && !fivexx && !nativeInvalid) {
    const verdict = classifyOutcome({ beforeText: before, afterText: after, visibleErrors: [], nativeInvalid, statuses: w.statuses, exceptions: w.ownExceptions.length, exceptionText: w.ownExceptions[0], urlChanged: canonicalUrl(urlBefore) !== canonicalUrl(s.currentUrl) });
    const unlimited = filled.filter((f) => (lengths[f.id] ?? 0) >= 5000 && f.maxLength < 0);
    // Accepted means the form's own save went through: a write answered 2xx and none was refused. Background reads
    // that happen to succeed meanwhile say nothing about the long value.
    const saved = w.writes.some((x) => x >= 200 && x < 300) && !w.writes.some((x) => x >= 400);
    if (verdict.outcome === "accepted" && saved && unlimited.length) {
      s.addFinding({ focus: [unlimited.map((f) => `[data-netras-id="${f.id}"]`).join(", "), ...fieldTargets(unlimited[0]!)], severity: "minor", kind: "no-length-limit", title: `Form "${job.name}" accepts 5,000 characters in the ${fieldName(unlimited[0]!)}`, detail: `The ${unlimited.map((f) => fieldName(f)).join(" and ")} on ${shortUrl(job.page)} have no maxlength and the form accepted a 5,000-character value (${verdict.why}). Unbounded input invites storage abuse and layout breakage.`, expectation: `Observe the form is accepted (${verdict.why}).` });
    }
  }
}
