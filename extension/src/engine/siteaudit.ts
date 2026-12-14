// Pure analysis for the site audit: titles, robots.txt, policy links, trackers and consent, user agents, logo links,
// header/footer layout and consistency. Unit tested. The in-page collection lives in pagesnap.ts.

// ---------- titles ----------

export type TitledPage = { url: string; title: string };

export function titleProblems(pages: TitledPage[]): { missing: string[]; duplicates: { title: string; urls: string[] }[]; length: { url: string; title: string; len: number }[] } {
  const missing: string[] = [];
  const byTitle = new Map<string, string[]>();
  const length: { url: string; title: string; len: number }[] = [];
  for (const p of pages) {
    const t = p.title.replace(/\s+/g, " ").trim();
    if (!t) {
      missing.push(p.url);
      continue;
    }
    const k = t.toLowerCase();
    byTitle.set(k, [...(byTitle.get(k) ?? []), p.url]);
    if (t.length < 10 || t.length > 70) length.push({ url: p.url, title: t, len: t.length });
  }
  const duplicates: { title: string; urls: string[] }[] = [];
  for (const [, urls] of byTitle) {
    if (urls.length > 1) duplicates.push({ title: pages.find((p) => p.url === urls[0])!.title.replace(/\s+/g, " ").trim(), urls });
  }
  return { missing, duplicates, length };
}

// ---------- robots.txt ----------

export type Robots = { groups: { agents: string[]; disallow: string[]; allow: string[] }[]; sitemaps: string[] };

export function parseRobots(text: string): Robots {
  const groups: Robots["groups"] = [];
  const sitemaps: string[] = [];
  let cur: Robots["groups"][number] | null = null;
  let lastWasAgent = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) continue;
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line);
    if (!m) continue;
    const key = m[1]!.toLowerCase();
    const val = m[2]!.trim();
    if (key === "user-agent") {
      if (!cur || !lastWasAgent) {
        cur = { agents: [], disallow: [], allow: [] };
        groups.push(cur);
      }
      cur.agents.push(val.toLowerCase());
      lastWasAgent = true;
      continue;
    }
    lastWasAgent = false;
    if (key === "sitemap") sitemaps.push(val);
    else if (cur && key === "disallow") {
      if (val) cur.disallow.push(val);
    } else if (cur && key === "allow") {
      if (val) cur.allow.push(val);
    }
  }
  return { groups, sitemaps };
}

/** True when the rules for every crawler ("*") disallow the whole site. */
export function robotsBlocksAll(r: Robots): boolean {
  return r.groups.some((g) => g.agents.includes("*") && g.disallow.includes("/") && !g.allow.some((a) => a === "/" || a.length > 1));
}

const SENSITIVE_PATH = /(admin|backup|bak|private|internal|secret|config|staging|debug|\.git|\.env|phpmyadmin|wp-admin|cpanel|db|database|dump|logs?|tmp|old|test|dev|api\/internal|management|console)/i;

/** Disallowed paths that point attackers at sensitive areas (robots.txt is public). */
export function sensitiveDisallows(r: Robots): string[] {
  const out: string[] = [];
  for (const g of r.groups) for (const d of g.disallow) if (d !== "/" && SENSITIVE_PATH.test(d) && !out.includes(d)) out.push(d);
  return out;
}

/** True when a robots.txt response is really a robots file and not an HTML page served for every path. */
export function looksLikeRobots(body: string, contentType: string): boolean {
  if (/text\/html/i.test(contentType) || /^\s*<(!doctype|html)/i.test(body)) return false;
  return /^\s*(user-agent|disallow|allow|sitemap)\s*:/im.test(body) || body.trim() === "";
}

// ---------- policies ----------

export type PolicyKind = "privacy" | "terms" | "cookie";

/** Which policy a link points to, from its text and URL. */
export function classifyPolicyLink(text: string, href: string): PolicyKind | null {
  const t = `${text} ${(() => {
    try {
      return new URL(href).pathname;
    } catch {
      return href;
    }
  })()}`.toLowerCase();
  if (/cookie[s]?[\s_-]*(policy|notice|statement|settings|preferences)|\/cookies?(\.html?|\/|$)|cookie-?policy/.test(t)) return "cookie";
  if (/privacy|data[\s_-]*protection|gdpr|datenschutz|\/privacy/.test(t)) return "privacy";
  if (/terms|conditions|\bt&cs?\b|\btos\b|terms[\s_-]*of[\s_-]*(use|service)|legal|imprint|impressum|\/legal/.test(t)) return "terms";
  return null;
}

// ---------- trackers and consent ----------

const TRACKER_HOSTS = [
  "google-analytics.com",
  "googletagmanager.com",
  "doubleclick.net",
  "googleadservices.com",
  "googlesyndication.com",
  "connect.facebook.net",
  "facebook.com/tr",
  "hotjar.com",
  "hotjar.io",
  "clarity.ms",
  "segment.io",
  "segment.com",
  "mixpanel.com",
  "amplitude.com",
  "fullstory.com",
  "bat.bing.com",
  "ads.linkedin.com",
  "snap.licdn.com",
  "analytics.tiktok.com",
  "static.ads-twitter.com",
  "matomo.cloud",
  "hs-analytics.net",
  "mc.yandex.ru",
  "cdn.heapanalytics.com",
  "quantserve.com",
  "scorecardresearch.com",
  "criteo.com",
  "taboola.com",
  "outbrain.com",
];

/** The tracker a URL belongs to, or null. */
export function trackerOf(url: string): string | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  const hp = (u.hostname + u.pathname).toLowerCase();
  for (const t of TRACKER_HOSTS) {
    if (t.includes("/") ? hp.startsWith(t) || hp.includes("." + t) : u.hostname === t || u.hostname.endsWith("." + t)) return t;
  }
  return null;
}

export const ACCEPT_WORDS = /\b(accept|agree|allow( all)?|got it|i understand|ok(ay)?|yes|consent|continue)\b/i;
export const REJECT_WORDS = /\b(reject|decline|deny|refuse|disagree|no,? thanks|(only|strictly) (necessary|essential)|necessary only|essential only|use necessary|opt[ -]?out|do not (sell|accept))\b/i;

/** Classifies a banner's buttons. */
export function consentButtons(labels: string[]): { accept: string[]; reject: string[] } {
  const accept: string[] = [];
  const reject: string[] = [];
  for (const l of labels) {
    if (REJECT_WORDS.test(l)) reject.push(l);
    else if (ACCEPT_WORDS.test(l)) accept.push(l);
  }
  return { accept, reject };
}

// ---------- browsers ----------

export type UserAgent = { name: string; ua: string; platform: string; mobile: boolean; width: number; height: number };

export const USER_AGENTS: UserAgent[] = [
  { name: "Chrome (Windows)", ua: "Mozilla/5.0 (Windows NT 10.0, Win64, x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36", platform: "Win32", mobile: false, width: 1366, height: 768 },
  { name: "Firefox (Windows)", ua: "Mozilla/5.0 (Windows NT 10.0, Win64, x64, rv:143.0) Gecko/20100101 Firefox/143.0", platform: "Win32", mobile: false, width: 1366, height: 768 },
  { name: "Safari (macOS)", ua: "Mozilla/5.0 (Macintosh, Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15", platform: "MacIntel", mobile: false, width: 1440, height: 900 },
  { name: "Edge (Windows)", ua: "Mozilla/5.0 (Windows NT 10.0, Win64, x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0", platform: "Win32", mobile: false, width: 1366, height: 768 },
  { name: "Safari (iPhone)", ua: "Mozilla/5.0 (iPhone, CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1", platform: "iPhone", mobile: true, width: 390, height: 844 },
  { name: "Chrome (Android)", ua: "Mozilla/5.0 (Linux, Android 10, K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36", platform: "Linux armv8l", mobile: true, width: 412, height: 915 },
];

const UNSUPPORTED = /(browser (is |isn.t |is not )?(not |un)?supported|unsupported browser|(isn.t|is not|not) supported (in|on|by) (your|this) browser|please (use|upgrade|update|switch to|download) (a |an |the )?(different|modern|newer|supported|latest|recent|another)?\s*(version of )?(your )?(browser|chrome|google chrome|edge|firefox|safari)|upgrade your browser|your browser is (out of date|outdated|too old)|best viewed (in|with) (google )?chrome|requires (google )?chrome)/i;

/** The "unsupported browser" sentence in a page's text, or null. */
export function unsupportedBrowserText(text: string): string | null {
  const m = UNSUPPORTED.exec(text.slice(0, 20000));
  if (!m) return null;
  const line = text.split("\n").find((l) => UNSUPPORTED.test(l)) ?? m[0];
  return line.trim().slice(0, 140);
}

export type BrowserView = { status?: number; title: string; textLength: number; exceptions: string[]; unsupported: string | null };

/** Differences between a page under an emulated browser and the baseline. */
export function compareBrowserView(base: BrowserView, other: BrowserView): { blocked: string | null; differences: string[] } {
  const differences: string[] = [];
  let blocked: string | null = null;
  if (other.unsupported && !base.unsupported) blocked = `the page says "${other.unsupported}"`;
  else if (other.status && base.status && other.status !== base.status && (other.status >= 400 || base.status >= 400)) blocked = `the server answers HTTP ${other.status} instead of ${base.status}`;
  if (!blocked) {
    if (other.status && base.status && other.status !== base.status) differences.push(`HTTP status ${other.status} instead of ${base.status}`);
    if (other.title.trim() !== base.title.trim()) differences.push(`title "${other.title.slice(0, 60)}" instead of "${base.title.slice(0, 60)}"`);
    if (base.textLength > 300 && other.textLength < base.textLength * 0.5) differences.push(`only ${other.textLength} characters of text instead of ${base.textLength}`);
    const extra = other.exceptions.filter((e) => !base.exceptions.includes(e));
    if (extra.length) differences.push(`JavaScript error: ${extra[0]!.slice(0, 120)}`);
  }
  return { blocked, differences };
}

// ---------- logo ----------

/** True when a link goes to the site's home page (the scope root, "/" or an index/home page). */
export function isHomeLink(href: string, scopeRoot: string): boolean {
  let u: URL;
  let root: URL;
  try {
    u = new URL(href, scopeRoot);
    root = new URL(scopeRoot);
  } catch {
    return false;
  }
  if (u.origin !== root.origin) return false;
  const p = u.pathname.replace(/\/(index|home|default)(\.(html?|php|aspx?|jsp))?$/i, "/").replace(/\/+$/, "/");
  const rp = root.pathname.replace(/\/+$/, "/");
  return p === rp || p === "/" || p + "/" === rp;
}

// ---------- header and footer ----------

export type Region = {
  left: number;
  right: number;
  top: number;
  bottom: number;
  height: number;
  links: string[];
  overflow: string[];
};

export type Layout = { width: number; viewportHeight: number; docHeight: number; header: Region | null; footer: Region | null };

/** Alignment problems of the header and footer on one page at one window size. */
export function layoutProblems(l: Layout): string[] {
  const out: string[] = [];
  const { header: h, footer: f } = l;
  if (h && f) {
    const dl = Math.round(f.left - h.left);
    const dr = Math.round(f.right - h.right);
    if (Math.abs(dl) > 4 || Math.abs(dr) > 4) out.push(`the footer spans ${Math.round(f.left)}–${Math.round(f.right)} px but the header spans ${Math.round(h.left)}–${Math.round(h.right)} px (edges differ by ${Math.abs(dl) > 4 ? `${Math.abs(dl)} px on the left` : ""}${Math.abs(dl) > 4 && Math.abs(dr) > 4 ? " and " : ""}${Math.abs(dr) > 4 ? `${Math.abs(dr)} px on the right` : ""})`);
  }
  for (const [name, r] of [["header", h], ["footer", f]] as const) {
    if (!r) continue;
    if (r.right > l.width + 2) out.push(`the ${name} is wider than the window (ends at ${Math.round(r.right)} px in a ${l.width} px window)`);
    if (r.overflow.length) out.push(`content sticks out of the ${name}: ${r.overflow.slice(0, 2).join(" · ")}`);
  }
  if (f && l.docHeight <= l.viewportHeight + 2 && f.bottom < l.viewportHeight - 24) {
    out.push(`on this short page the footer ends at ${Math.round(f.bottom)} px, leaving a ${Math.round(l.viewportHeight - f.bottom)} px gap below it instead of sitting at the bottom of the window`);
  }
  return out;
}

/** Pages whose header (or footer) links differ from what most pages show. */
export function inconsistentRegions(pages: { url: string; links: string[] | null; height: number }[]): { url: string; missing: string[]; extra: string[]; height?: { mine: number; usual: number } }[] {
  const present = pages.filter((p) => p.links);
  if (present.length < 2) return [];
  const sig = (l: string[]) => [...new Set(l.map((x) => x.toLowerCase()))].sort().join("|");
  const counts = new Map<string, number>();
  for (const p of present) counts.set(sig(p.links!), (counts.get(sig(p.links!)) ?? 0) + 1);
  const [usualSig, usualCount] = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]!;
  const heights = present.map((p) => p.height).sort((a, b) => a - b);
  const usualH = heights[Math.floor(heights.length / 2)]!;
  const usual = usualSig.split("|").filter(Boolean);
  const out: { url: string; missing: string[]; extra: string[]; height?: { mine: number; usual: number } }[] = [];
  for (const p of present) {
    const mine = sig(p.links!).split("|").filter(Boolean);
    const linksDiffer = usualCount >= 2 && sig(p.links!) !== usualSig;
    const heightDiffers = usualH > 0 && Math.abs(p.height - usualH) > Math.max(16, usualH * 0.3);
    if (!linksDiffer && !heightDiffers) continue;
    out.push({ url: p.url, missing: linksDiffer ? usual.filter((x) => !mine.includes(x)) : [], extra: linksDiffer ? mine.filter((x) => !usual.includes(x)) : [], ...(heightDiffers ? { height: { mine: Math.round(p.height), usual: Math.round(usualH) } } : {}) });
  }
  return out;
}

/** A list of URLs for a finding's detail: "a, b and 3 more". */
export function listUrls(urls: string[], max = 6): string {
  const shown = urls.slice(0, max);
  const more = urls.length - shown.length;
  return shown.join(", ") + (more > 0 ? ` and ${more} more` : "");
}
