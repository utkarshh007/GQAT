// In-page collectors for the audit and security modes. Every exported UPPER_CASE function runs inside the tested
// page (stringified through Session.call) and must be self-contained. They only read the DOM; they never change it.
import type { Region } from "./siteaudit.ts";

export type PageSnap = {
  url: string;
  title: string;
  hasTitle: boolean;
  metaDescription: string | null;
  viewport: boolean;
  metaCharset: boolean;
  https: boolean;
  icons: { rel: string; href: string }[];
  links: { href: string; text: string; where: "header" | "footer" | "body" }[];
  logo: { desc: string; kind: "img" | "svg" | "text"; clickable: boolean; href: string | null; namedHome?: boolean } | null;
  header: Region | null;
  footer: Region | null;
  width: number;
  viewportHeight: number;
  docHeight: number;
  brokenIcons: string[];
  unnamedIconControls: string[];
  mixed: string[];
  forms: { action: string; method: string; hasPassword: boolean; passwordAutocomplete: (string | null)[]; hiddenNames: string[]; fields: number; label: string; names: string[] }[];
  buttons: number;
  storage: { store: string; key: string; reason: string }[];
};

/**
 * Reads what the audit needs from the current page. `storageKey`/`jwt` are regex sources (from probes.ts); values of
 * storage entries are tested here and never leave the page.
 */
export async function AUDIT_SNAPSHOT(storageKey: string, jwt: string): Promise<PageSnap> {
  const clean = (s: string | null | undefined, n = 80) => (s || "").replace(/\s+/g, " ").trim().slice(0, n);
  const vis = (e: Element) => {
    const r = e.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const cs = getComputedStyle(e);
    return cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0.05;
  };
  const cls = (e: Element) => e.getAttribute("class") || "";
  const desc = (e: Element) => {
    const t = e.tagName.toLowerCase();
    const id = e.id ? "#" + e.id : "";
    const c = cls(e).trim() ? "." + cls(e).trim().split(/\s+/).slice(0, 2).join(".") : "";
    const txt = clean((e as HTMLElement).innerText || e.getAttribute("aria-label") || e.getAttribute("alt") || e.getAttribute("src") || "", 40);
    return `${t}${id}${c}${txt ? ` "${txt}"` : ""}`;
  };
  const top = (sel: string, last: boolean) => {
    const all = Array.from(document.querySelectorAll(sel)).filter((e) => vis(e) && !e.parentElement?.closest("article, aside, dialog, [role=dialog], section header, section footer, main header, main footer, header, footer"));
    return (last ? all[all.length - 1] : all[0]) || null;
  };
  // The brand link: a link home ("/", or named "home") holding an image, an SVG or a logo/brand element. Sites with a
  // sidebar keep it there, not in a <header>.
  const homeish = (a: HTMLAnchorElement) => {
    let path = "";
    try {
      path = new URL(a.href).pathname;
    } catch {}
    return path === "/" || /\bhome\b/i.test([a.getAttribute("aria-label"), a.getAttribute("title"), a.querySelector("img")?.getAttribute("alt")].join(" "));
  };
  const brandish = (a: Element) => !!a.querySelector("img, svg, [class*=logo i], [id*=logo i]") || /logo|brand/i.test(a.getAttribute("class") || "");
  const homeLink = (Array.from(document.querySelectorAll("a[href]")) as HTMLAnchorElement[]).find((a) => vis(a) && homeish(a) && brandish(a)) || null;
  // The site header is the banner holding the site's navigation or brand link. A <header> with neither is a page's
  // own title banner (hero), not site chrome.
  const isChrome = (e: Element) => !!e.querySelector("nav, [role=navigation]") || (!!homeLink && e.contains(homeLink));
  let headerEl: Element | null = top("header, [role=banner]", false);
  if (headerEl && !isChrome(headerEl)) headerEl = null;
  if (!headerEl && homeLink) headerEl = homeLink.closest("header, [role=banner], aside, nav, [role=navigation]");
  if (!headerEl) {
    const nav = Array.from(document.querySelectorAll("nav, [role=navigation]")).find((n) => vis(n) && n.getBoundingClientRect().top + scrollY < 200);
    headerEl = nav || null;
  }
  const footerEl = top("footer, [role=contentinfo]", true);
  const W = document.documentElement.clientWidth || innerWidth;
  const inScroller = (e: Element, stop: Element) => {
    for (let p = e.parentElement; p && p !== stop; p = p.parentElement) {
      const o = getComputedStyle(p).overflowX;
      if (o === "auto" || o === "scroll" || o === "hidden" || o === "clip") return true;
    }
    return false;
  };
  const region = (e: Element | null, isLogo: (a: Element) => boolean): Region | null => {
    if (!e) return null;
    const r = e.getBoundingClientRect();
    // A region that clips its own content (overflow hidden/clip) can't show anything outside its box.
    const clips = /hidden|clip/.test(getComputedStyle(e).overflowX);
    const links = Array.from(e.querySelectorAll("a[href]"))
      .filter((a) => vis(a) && !isLogo(a))
      .map((a) => clean((a as HTMLElement).innerText || a.getAttribute("aria-label") || a.getAttribute("title") || a.getAttribute("href"), 40))
      .filter(Boolean)
      .slice(0, 40);
    const overflow = Array.from(e.querySelectorAll("*"))
      .filter((c) => {
        if (clips || !vis(c) || inScroller(c, e) || c.closest("[aria-hidden=true]")) return false;
        const cr = c.getBoundingClientRect();
        return cr.right > r.right + 2 || cr.left < r.left - 2;
      })
      .filter((c, _i, arr) => !arr.some((o) => o !== c && o.contains(c)))
      .slice(0, 3)
      .map((c) => `${desc(c)} reaches ${Math.round(c.getBoundingClientRect().left)}–${Math.round(c.getBoundingClientRect().right)} px`);
    return { left: r.left, right: r.right, top: r.top + scrollY, bottom: r.bottom + scrollY, height: r.height, links, overflow };
  };
  // Logo: an image/SVG/brand element in the header whose class, id, alt or src says "logo"; else the first image there.
  const logoWords = (e: Element) => [cls(e), e.id, e.getAttribute("alt"), e.getAttribute("src"), e.getAttribute("aria-label"), e.getAttribute("href")].join(" ");
  const root: Element = headerEl || document.body;
  // UI icons (icon-font/icon-set SVGs, small decorative glyphs) are not logos.
  const iconLike = (e: Element) => {
    if (e.tagName.toLowerCase() !== "svg") return false;
    const r = e.getBoundingClientRect();
    return /\b(lucide|feather|icon|bi|fa|heroicon|material)\b|lucide-|icon-/i.test(cls(e)) || (e.getAttribute("aria-hidden") === "true" && r.width <= 32 && r.height <= 32);
  };
  const cands = Array.from(root.querySelectorAll("img, svg, [class*=logo i], [id*=logo i], .brand, .navbar-brand, .site-title")).filter((e) => vis(e) && !iconLike(e));
  let logoEl: Element | null = homeLink && root.contains(homeLink) ? (Array.from(homeLink.querySelectorAll("img, svg, [class*=logo i]")).find(vis) || homeLink) : null;
  if (!logoEl) logoEl = cands.find((e) => /logo/i.test(logoWords(e))) || null;
  if (!logoEl && headerEl) logoEl = cands.find((e) => headerEl!.contains(e) && /^(img|svg)$/i.test(e.tagName)) || cands.find((e) => /brand|site-title/i.test(cls(e))) || null;
  if (logoEl && logoEl.tagName.toLowerCase() === "svg" && logoEl.closest("button") && !/logo/i.test(logoWords(logoEl))) logoEl = null;
  const logoLink = logoEl ? (logoEl.closest("a[href], button, [role=link], [onclick]") as HTMLElement | null) : null;
  const logo = logoEl
    ? {
        desc: desc(logoEl),
        kind: (logoEl.tagName.toLowerCase() === "img" ? "img" : logoEl.tagName.toLowerCase() === "svg" ? "svg" : logoEl.querySelector("img") ? "img" : logoEl.querySelector("svg") ? "svg" : "text") as "img" | "svg" | "text",
        clickable: !!logoLink || logoEl.hasAttribute("onclick"),
        href: logoLink && logoLink.tagName === "A" ? (logoLink as HTMLAnchorElement).href : null,
        // The site calls this link its home (an app's home is often its dashboard, not "/").
        namedHome: !!logoLink && logoLink.tagName === "A" && homeish(logoLink as HTMLAnchorElement),
      }
    : null;
  const isLogoLink = (a: Element) => !!logoEl && (a.contains(logoEl) || a === logoLink);
  // Links.
  const links: PageSnap["links"] = [];
  for (const a of Array.from(document.querySelectorAll("a[href]")).slice(0, 400)) {
    const href = (a as HTMLAnchorElement).href;
    if (!/^https?:/i.test(href)) continue;
    const where = footerEl && footerEl.contains(a) ? "footer" : headerEl && headerEl.contains(a) ? "header" : "body";
    links.push({ href, text: clean((a as HTMLElement).innerText || a.getAttribute("aria-label") || a.getAttribute("title"), 60), where });
  }
  // Icons: images that are icon-like (small, named icon, or inside a control) and failed to load or render at 0×0.
  const brokenIcons: string[] = [];
  const iconish = (i: HTMLImageElement) => {
    const r = i.getBoundingClientRect();
    const words = [i.getAttribute("src"), cls(i), i.getAttribute("alt"), i.id].join(" ");
    return (r.width > 0 && r.width <= 64 && r.height <= 64) || /icon|ico\b|glyph|sprite|logo|favicon/i.test(words) || !!i.closest("button, a, [role=button], nav, header, footer");
  };
  for (const img of Array.from(document.images).slice(0, 300)) {
    const src = img.getAttribute("src") || "";
    if (!src || img.loading === "lazy" && !img.complete) continue;
    if (!iconish(img)) continue;
    let broken = img.complete && img.naturalWidth === 0;
    if (broken) broken = await img.decode().then(() => false, () => true);
    if (broken) brokenIcons.push(`image ${img.currentSrc || img.src} (${desc(img)}) failed to load`);
    else if (img.getClientRects().length && getComputedStyle(img).display !== "none" && (img.getBoundingClientRect().width < 1 || img.getBoundingClientRect().height < 1) && img.getAttribute("width") !== "0" && img.closest("button, a, [role=button]")) brokenIcons.push(`image ${img.currentSrc || img.src} (${desc(img)}) renders at 0×0`);
  }
  for (const u of Array.from(document.querySelectorAll("svg use")).slice(0, 200)) {
    const h = u.getAttribute("href") || u.getAttribute("xlink:href") || "";
    if (h.startsWith("#") && !document.getElementById(h.slice(1))) brokenIcons.push(`SVG icon <use href="${h}"> points to a symbol that does not exist`);
  }
  const fontIcon = /(^|\s)(fa|fas|far|fab|fal|fa-solid|fa-regular|bi|glyphicon|material-icons|material-symbols-\w+|icon|ion-icon|las|lab)(\s|$)|(^|\s)(fa|bi|icon|glyphicon|ti|ri|la|feather)-[\w-]+/;
  for (const e of Array.from(document.querySelectorAll("i, span")).slice(0, 2000)) {
    if (!fontIcon.test(cls(e)) || !e.getClientRects().length) continue;
    const before = getComputedStyle(e, "::before").content;
    const after = getComputedStyle(e, "::after").content;
    const empty = (c: string) => !c || c === "none" || c === "normal" || c === '""';
    const text = clean((e as HTMLElement).innerText);
    const r = e.getBoundingClientRect();
    if (empty(before) && empty(after) && !text && !e.querySelector("svg, img")) brokenIcons.push(`icon-font element ${desc(e)} shows nothing (no glyph)`);
    else if (r.width < 1 || r.height < 1) brokenIcons.push(`icon ${desc(e)} renders at 0×0`);
  }
  // Icon-only controls without an accessible name.
  const unnamedIconControls = Array.from(document.querySelectorAll("a[href], button, [role=button]"))
    .filter((e) => vis(e) && !clean((e as HTMLElement).innerText) && !!e.querySelector("img, svg, i, span[class*=icon i]"))
    .filter((e) => !e.getAttribute("aria-label") && !e.getAttribute("aria-labelledby") && !e.getAttribute("title") && !e.querySelector("img[alt]:not([alt='']), svg[aria-label], svg title"))
    .slice(0, 6)
    .map((e) => e.outerHTML.replace(/\s+/g, " ").slice(0, 110));
  // Mixed content references on an HTTPS page.
  const mixed: string[] = [];
  if (location.protocol === "https:") {
    for (const e of Array.from(document.querySelectorAll("img[src], script[src], iframe[src], audio[src], video[src], source[src], link[href][rel~=stylesheet], link[href][rel~=icon], object[data]"))) {
      const u = e.getAttribute("src") || e.getAttribute("href") || e.getAttribute("data") || "";
      if (/^http:\/\//i.test(u)) mixed.push(`${e.tagName.toLowerCase()} ${u}`);
    }
  }
  // Forms.
  const forms: PageSnap["forms"] = Array.from(document.querySelectorAll("form"))
    .slice(0, 30)
    .map((f) => {
      const pw = Array.from(f.querySelectorAll("input[type=password]"));
      return {
        action: (f as HTMLFormElement).action || location.href,
        method: (f.getAttribute("method") || "").toLowerCase(),
        hasPassword: pw.length > 0,
        passwordAutocomplete: pw.map((p) => p.getAttribute("autocomplete")),
        hiddenNames: Array.from(f.querySelectorAll("input[type=hidden]")).map((h) => h.getAttribute("name") || "").filter(Boolean),
        fields: f.querySelectorAll("input:not([type=hidden]):not([type=submit]):not([type=button]), select, textarea").length,
        names: Array.from(f.querySelectorAll("input[name], textarea[name]"))
          .filter((i) => /^(text|search|email|url|tel|number|textarea|)$/i.test(i.tagName === "TEXTAREA" ? "textarea" : i.getAttribute("type") || ""))
          .map((i) => i.getAttribute("name") || "")
          .slice(0, 10),
        label: clean(f.getAttribute("aria-label") || f.id || (f.querySelector("h1,h2,h3,legend") || { textContent: "" }).textContent || "", 50),
      };
    });
  const buttons = Array.from(document.querySelectorAll("button, input[type=button], input[type=submit], [role=button]")).filter(vis).length;
  // Storage: key names only; values are inspected here and never returned.
  const storage: PageSnap["storage"] = [];
  const keyRe = new RegExp(storageKey, "i");
  const jwtRe = new RegExp(jwt);
  for (const [name, st] of [["localStorage", () => localStorage], ["sessionStorage", () => sessionStorage]] as const) {
    try {
      const s = st();
      for (let i = 0; i < Math.min(s.length, 200); i++) {
        const k = s.key(i) || "";
        const v = s.getItem(k) || "";
        const reason = jwtRe.test(v) ? "holds a JSON Web Token" : keyRe.test(k) && v.length >= 16 ? "its name suggests a credential" : "";
        if (reason) storage.push({ store: name, key: k.slice(0, 80), reason });
      }
    } catch {
      /* storage blocked */
    }
  }
  return {
    url: location.href,
    title: document.title,
    hasTitle: !!document.querySelector("head > title, title"),
    metaDescription: document.querySelector('meta[name="description" i]')?.getAttribute("content") ?? null,
    viewport: !!document.querySelector('meta[name="viewport" i]'),
    metaCharset: !!document.querySelector("meta[charset], meta[http-equiv='Content-Type' i]"),
    https: location.protocol === "https:",
    icons: Array.from(document.querySelectorAll("link[rel][href]"))
      .filter((l) => /(^|\s)(icon|shortcut icon|apple-touch-icon)(\s|$)/i.test(l.getAttribute("rel") || ""))
      .map((l) => ({ rel: (l.getAttribute("rel") || "").toLowerCase(), href: (l as HTMLLinkElement).href })),
    links,
    logo,
    header: region(headerEl, isLogoLink),
    footer: region(footerEl, isLogoLink),
    width: W,
    viewportHeight: innerHeight,
    docHeight: Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0),
    brokenIcons: brokenIcons.slice(0, 8),
    unnamedIconControls,
    mixed: mixed.slice(0, 10),
    forms,
    buttons,
    storage,
  };
}

export type ResponsiveExtra = { navVisible: number; navTotal: number; hasToggle: boolean; smallText: { count: number; examples: string[] }; header: Region | null; footer: Region | null; docHeight: number; viewportHeight: number; width: number };

/** Layout facts at the current window size: main navigation reachability, small text, header/footer boxes. */
export function RESPONSIVE_EXTRA(): ResponsiveExtra {
  const clean = (s: string | null | undefined, n = 40) => (s || "").replace(/\s+/g, " ").trim().slice(0, n);
  const vis = (e: Element) => {
    const r = e.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const cs = getComputedStyle(e);
    return cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0.05;
  };
  const top = (sel: string, last: boolean) => {
    const all = Array.from(document.querySelectorAll(sel)).filter((e) => vis(e) && !e.parentElement?.closest("article, aside, dialog, [role=dialog], main header, main footer, header, footer"));
    return (last ? all[all.length - 1] : all[0]) || null;
  };
  const headerEl = top("header, [role=banner]", false);
  const footerEl = top("footer, [role=contentinfo]", true);
  const nav = (headerEl && headerEl.querySelector("nav, [role=navigation]")) || headerEl || document.querySelector("nav, [role=navigation]");
  const navLinks = nav ? Array.from(nav.querySelectorAll("a[href]")) : [];
  const toggle = Array.from(document.querySelectorAll("button, [role=button], a, summary")).some(
    (b) =>
      vis(b) &&
      (b.hasAttribute("aria-expanded") || b.hasAttribute("aria-controls") || /menu|hamburger|burger|nav-?toggle|navbar-toggler|toggle/i.test([b.getAttribute("class"), b.id, b.getAttribute("aria-label"), (b as HTMLElement).innerText].join(" ")) || /^[☰≡]$/.test(clean((b as HTMLElement).innerText))) &&
      (!headerEl || headerEl.contains(b) || b.getBoundingClientRect().top < 120),
  );
  const small: string[] = [];
  let count = 0;
  for (const e of Array.from(document.querySelectorAll("body *")).slice(0, 3000)) {
    if (!Array.from(e.childNodes).some((n) => n.nodeType === 3 && (n.textContent || "").trim().length > 15) || !vis(e)) continue;
    const fs = parseFloat(getComputedStyle(e).fontSize);
    if (fs < 12) {
      count++;
      if (small.length < 3) small.push(`${e.tagName.toLowerCase()} "${clean((e as HTMLElement).innerText)}" at ${fs}px`);
    }
  }
  const region = (e: Element | null) => {
    if (!e) return null;
    const r = e.getBoundingClientRect();
    const overflow = Array.from(e.querySelectorAll("*"))
      .filter((c) => vis(c) && (c.getBoundingClientRect().right > r.right + 2 || c.getBoundingClientRect().left < r.left - 2))
      .filter((c, _i, arr) => !arr.some((o) => o !== c && o.contains(c)))
      .slice(0, 3)
      .map((c) => `${c.tagName.toLowerCase()} "${clean((c as HTMLElement).innerText)}" reaches ${Math.round(c.getBoundingClientRect().right)} px`);
    return { left: r.left, right: r.right, top: r.top + scrollY, bottom: r.bottom + scrollY, height: r.height, links: [], overflow };
  };
  return {
    navVisible: navLinks.filter(vis).length,
    navTotal: navLinks.length,
    hasToggle: toggle,
    smallText: { count, examples: small },
    header: region(headerEl),
    footer: region(footerEl),
    docHeight: Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0),
    viewportHeight: innerHeight,
    width: document.documentElement.clientWidth || innerWidth,
  };
}

export type BannerSnap = { found: boolean; desc: string; text: string; buttons: string[] };

/** A cookie/consent banner on the page: visible element mentioning cookies/consent that holds buttons. */
export function CONSENT_BANNER(): BannerSnap {
  const vis = (e: Element) => {
    const r = e.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const cs = getComputedStyle(e);
    return cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0.05;
  };
  const clean = (s: string | null | undefined, n = 200) => (s || "").replace(/\s+/g, " ").trim().slice(0, n);
  const words = /cookie|consent|gdpr|privacy preferences|tracking/i;
  const cands = Array.from(document.querySelectorAll("[id*=cookie i], [class*=cookie i], [id*=consent i], [class*=consent i], [id*=gdpr i], [class*=gdpr i], [role=dialog], [role=alertdialog], dialog, [aria-modal=true], div, section, aside"))
    .filter((e) => {
      if (!vis(e)) return false;
      const t = (e as HTMLElement).innerText || "";
      if (!words.test(t) || t.length > 3000) return false;
      const cs = getComputedStyle(e);
      const fixed = cs.position === "fixed" || cs.position === "sticky";
      const named = /cookie|consent|gdpr|cmp|onetrust|cookiebot|usercentrics/i.test((e.getAttribute("class") || "") + " " + e.id);
      return (fixed || named || e.matches("[role=dialog], [role=alertdialog], dialog, [aria-modal=true]")) && !!e.querySelector("button, a[role=button], [role=button], input[type=button], input[type=submit], a[href]");
    });
  // The smallest such element is the banner itself.
  const el = cands.sort((a, b) => ((a as HTMLElement).innerText || "").length - ((b as HTMLElement).innerText || "").length)[0];
  if (!el) return { found: false, desc: "", text: "", buttons: [] };
  const buttons = Array.from(el.querySelectorAll("button, [role=button], input[type=button], input[type=submit], a"))
    .filter(vis)
    .map((b) => clean((b as HTMLElement).innerText || (b as HTMLInputElement).value || b.getAttribute("aria-label"), 40))
    .filter(Boolean);
  return { found: true, desc: `${el.tagName.toLowerCase()}${el.id ? "#" + el.id : ""}`, text: clean((el as HTMLElement).innerText, 160), buttons };
}
