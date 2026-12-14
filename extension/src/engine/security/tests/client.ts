// WSTG client-side security tests (OWASP WSTG 11 — Client-side Testing). Each is an independent SecTest that uses only
// the SecCtx API: it navigates to an in-scope page with showInTab(), then reads the live DOM / inline script text with
// ctx.call to confirm proof-of-presence. Markers are inert (a benign <b data-nsp>, an inert CSS custom property, an
// in-scope marker URL); no attacker JavaScript is ever executed and no secret value is read. Detection that is static
// (source->sink in script text) or observational says so in the finding detail and via ctx.note(). See the injection
// agent's file for the lab-manifest rationale and ARCHITECTURE.md "v1.2: WSTG deep-security tests".
import type { SecCtx } from "../context.ts";
import type { SecTest } from "../registry.ts";
import { withHashParam, withParam } from "../../probes.ts";
import { benignHtmlMarker, clientRedirectFlow, cssMarkerInjection, domXssFlow, insecureMessaging, insecureWebSockets, resourceFlow } from "../clienthelpers.ts";

/** `hash`: the param lives in a single-page app's hash route ("#/search?q="), so it is set there. */
type Lab = { url: string; param?: string; hash?: boolean };

/** The demo "lab manifest" for the client-side area: a conventional in-scope JSON file listing planted pages by
 * technique (traps first). On a real site it 404s and each test falls back to discovered pages/params, so there are no
 * false positives. Same trick as the injection area. */
const manifestCache = new WeakMap<object, Promise<Record<string, Lab[]>>>();
async function labManifest(ctx: SecCtx): Promise<Record<string, Lab[]>> {
  const cached = manifestCache.get(ctx.s);
  if (cached) return cached;
  const p = (async () => {
    try {
      const url = new URL("/wstg/client.json", ctx.root).toString();
      const r = await ctx.probe(url, { keepBody: 20000 });
      if (r.status !== 200 || !/json/i.test(r.headers["content-type"] ?? "")) return {};
      const data = JSON.parse(r.body) as Record<string, Lab[]>;
      const origin = new URL(ctx.root).origin;
      const out: Record<string, Lab[]> = {};
      for (const [kind, list] of Object.entries(data)) out[kind] = (list || []).map((e) => ({ url: new URL(e.url, ctx.root).toString(), param: e.param })).filter((e) => sameOrigin(e.url, origin));
      return out;
    } catch {
      return {};
    }
  })();
  manifestCache.set(ctx.s, p);
  return p;
}
function sameOrigin(url: string, origin: string): boolean {
  try {
    return new URL(url).origin === origin;
  } catch {
    return false;
  }
}

/** Candidate pages for a technique: the manifest's entries, else discovered param targets (bounded). */
async function pages(ctx: SecCtx, kind: string, limit = 6): Promise<Lab[]> {
  const lab = (await labManifest(ctx))[kind] ?? [];
  if (lab.length) return lab.slice(0, limit);
  return ctx.paramTargets(ctx.targetLimit(limit)).map((t) => ({ url: t.url, param: t.param }));
}

/** The URL with the candidate's param set, in the query or in the hash route. */
function setParam(c: Lab, value: string): string {
  return c.hash ? withHashParam(c.url, c.param!, value) : withParam(c.url, c.param!, value);
}
function rid(): string {
  return Math.random().toString(36).slice(2, 8);
}
/** All inline <script> text on the current page, concatenated (bounded) — read without executing anything. */
function readScripts(ctx: SecCtx): Promise<string> {
  return ctx.call(() => Array.from(document.scripts).map((s) => (s.src ? "" : s.textContent || "")).join("\n").slice(0, 40000)).catch(() => "");
}

// ---------------------------------------------------------------- HTML injection (non-script markup renders)
const htmlInjection: SecTest = {
  id: "html-injection",
  title: "HTML Injection (reflected markup)",
  area: "client-side",
  needs: "safe",
  async run(ctx, until) {
    const hashed: Lab[] = ctx.hashTargets(ctx.targetLimit(4)).map((t) => ({ url: t.url, param: t.param, hash: true }));
    for (const c of [...(await pages(ctx, "html")), ...hashed]) {
      if (ctx.out(until) || !c.param) return;
      ctx.check();
      const id = rid();
      const navUrl = setParam(c, benignHtmlMarker(id));
      if (!(await ctx.showInTab(navUrl))) continue;
      const tag = await ctx.call((mid: string) => {
        const el = document.querySelector(`[data-nsp="${mid}"]`);
        return el ? el.tagName.toLowerCase() : "";
      }, id).catch(() => "");
      if (tag !== "b") continue; // escaped reflection (the trap) leaves no real element
      const path = new URL(c.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "html-injection",
        title: `HTML injection: parameter "${c.param}" on ${path} renders injected markup`,
        detail: `A benign, non-script HTML marker placed in "${c.param}" became a real <${tag}> element in the page (confirmed in the live DOM), so the value is written into the page without escaping. Unlike the v1.1 reflected-XSS check (script context), this is injected formatting/markup — an attacker could inject links, iframes or a fake form. The marker runs no script.`,
        url: navUrl,
        steps: [`Open ${navUrl}`, `Inspect the result (DevTools → Elements) and find the injected <${tag} data-nsp> element`, "Confirm the value is rendered as markup rather than shown as text"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- DOM-based XSS (source->sink, marker-confirmed)
const domXss: SecTest = {
  id: "dom-xss",
  title: "DOM-based Cross-Site Scripting",
  area: "client-side",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await pages(ctx, "domxss")) {
      if (ctx.out(until)) return;
      ctx.check();
      if (!(await ctx.showInTab(c.url))) continue;
      const flow = domXssFlow(await readScripts(ctx));
      if (!flow) continue;
      // Confirm (where possible) that a benign hash marker is reflected into the DOM by the sink — no script runs.
      const id = rid();
      const markerUrl = `${c.url}#${encodeURIComponent(benignHtmlMarker(id))}`;
      let confirmed = false;
      if (await ctx.showInTab(markerUrl)) confirmed = await ctx.call((mid: string) => !!document.querySelector(`[data-nsp="${mid}"]`), id).catch(() => false);
      const path = new URL(c.url).pathname;
      ctx.finding({
        severity: confirmed ? "critical" : "major",
        kind: "dom-xss",
        title: `DOM-based XSS: ${path} flows ${flow.source} into ${flow.sink}`,
        detail: `Page script reads an attacker-controllable source (${flow.source}) and writes it into a dangerous sink (${flow.sink}) in the browser, with no server round-trip. ${confirmed ? "A benign HTML marker placed in the URL fragment was reflected into the DOM, confirming the flow" : "The source->sink flow was found by reading the page's script text (static heuristic). Confirm the data is not sanitised in between"}. No script was executed to prove this.`,
        url: markerUrl,
        steps: [`Open ${c.url}`, `Review the inline script: ${flow.source} is written to ${flow.sink}`, confirmed ? `Open ${markerUrl} and observe the marker appears in the DOM` : "Trace whether the value is sanitised before reaching the sink"],
      });
      ctx.note(`DOM-XSS is detected by a source->sink flow in the page's script (${flow.source} → ${flow.sink})${confirmed ? ", confirmed with a benign DOM marker" : " (static heuristic)"}. No script is ever run.`);
      return;
    }
  },
};

// ---------------------------------------------------------------- iframe injection (param becomes a frame src)
const iframeInjection: SecTest = {
  id: "iframe-injection",
  title: "Iframe Injection",
  area: "client-side",
  needs: "safe",
  async run(ctx, until) {
    const marker = new URL("/wstg/client/frame-marker", ctx.root).toString();
    for (const c of await pages(ctx, "iframe")) {
      if (ctx.out(until) || !c.param) return;
      ctx.check();
      const navUrl = withParam(c.url, c.param, marker);
      if (!(await ctx.showInTab(navUrl))) continue;
      const hit = await ctx.call((needle: string) => Array.from(document.querySelectorAll("iframe, frame")).some((f) => (f.getAttribute("src") || "").includes(needle)), "/wstg/client/frame-marker").catch(() => false);
      if (!hit) continue;
      const path = new URL(c.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "iframe-injection",
        title: `Iframe injection: "${c.param}" on ${path} controls a frame's source`,
        detail: `A value in "${c.param}" ended up as the src of an <iframe> in the page (confirmed: an in-scope marker URL became a frame source). An attacker can frame arbitrary content inside the trusted page for phishing or clickjacking. Only an in-scope marker was used. The scope guard blocks any off-site frame.`,
        url: navUrl,
        steps: [`Open ${navUrl}`, "Inspect the page (DevTools → Elements) and find the <iframe> whose src is taken from the parameter", "Confirm an attacker-supplied URL would be framed"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- client-side URL redirect (DOM open redirect)
const clientUrlRedirect: SecTest = {
  id: "client-url-redirect",
  title: "Client-side URL Redirect (DOM open redirect)",
  area: "client-side",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await pages(ctx, "credirect")) {
      if (ctx.out(until)) return;
      ctx.check();
      if (!(await ctx.showInTab(c.url))) continue;
      const flow = clientRedirectFlow(await readScripts(ctx));
      if (!flow) continue;
      // Observation: feed a benign IN-SCOPE marker path via the fragment and see whether client script navigates to it
      // (the scope guard blocks any off-site hop, so this never leaves scope).
      const landing = "/wstg/client/redir-landing";
      let observed = false;
      if (await ctx.showInTab(`${c.url}#${landing}`)) observed = ctx.s.currentUrl.includes(landing);
      const path = new URL(c.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "client-url-redirect",
        title: `Client-side open redirect: ${path} drives ${flow.sink} from ${flow.source}`,
        detail: `Page script passes an attacker-controllable source (${flow.source}) into a browser navigation sink (${flow.sink}), so the destination is chosen in the browser. ${observed ? "A benign in-scope marker target was observed being used by the client script" : "Detected by reading the script text (static heuristic)"}. Distinct from the v1.1 server open-redirect, which happens via a Location header. Only in-scope targets were used — the scope guard blocks any real off-site redirect.`,
        url: c.url,
        steps: [`Open ${c.url}`, `Review the script: ${flow.source} is passed to ${flow.sink}`, "Confirm an attacker-controlled URL would send the user off-site"],
      });
      ctx.note(`Client-side redirect is detected from a source->sink flow (${flow.source} → ${flow.sink})${observed ? ", confirmed with an in-scope marker" : " (static heuristic)"}. The scope guard prevents any off-site navigation.`);
      return;
    }
  },
};

// ---------------------------------------------------------------- CSS injection (param lands in a style context)
const cssInjection: SecTest = {
  id: "css-injection",
  title: "CSS Injection",
  area: "client-side",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await pages(ctx, "css")) {
      if (ctx.out(until) || !c.param) return;
      ctx.check();
      const id = rid();
      const mk = cssMarkerInjection(id);
      const navUrl = withParam(c.url, c.param, mk.value);
      if (!(await ctx.showInTab(navUrl))) continue;
      // Confirm the injected inert custom property took effect somewhere (inline style or <style> block).
      const landed = await ctx.call(
        (prop: string, expect: string) => {
          if (document.querySelector("style")?.textContent?.includes(prop)) return true;
          for (const el of Array.from(document.querySelectorAll<HTMLElement>("[style]"))) {
            if (getComputedStyle(el).getPropertyValue(prop).trim() === expect) return true;
          }
          return false;
        },
        mk.prop,
        mk.expect,
      ).catch(() => false);
      if (!landed) continue;
      const path = new URL(c.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "css-injection",
        title: `CSS injection: "${c.param}" on ${path} is reflected into a style context`,
        detail: `A value in "${c.param}" was placed into a CSS style context unescaped: a benign inert custom property (${mk.prop}) injected through it took effect in the page. An attacker could inject CSS to exfiltrate data via attribute selectors or mount UI-redress attacks. The injected property is harmless (it sets no behaviour).`,
        url: navUrl,
        steps: [`Open ${navUrl}`, `Inspect the element's styles (DevTools → Elements → Styles) and find the injected ${mk.prop} property`, "Confirm the parameter reaches a <style>/style= context without escaping"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- client resource manipulation (resource URL control)
const clientResourceManipulation: SecTest = {
  id: "client-resource-manipulation",
  title: "Client-side Resource Manipulation",
  area: "client-side",
  needs: "safe",
  async run(ctx, until) {
    const marker = new URL("/wstg/client/res-marker.css", ctx.root).toString();
    for (const c of await pages(ctx, "resource")) {
      if (ctx.out(until) || !c.param) return;
      ctx.check();
      const navUrl = withParam(c.url, c.param, marker);
      if (!(await ctx.showInTab(navUrl))) continue;
      const hit = await ctx.call((needle: string) => Array.from(document.querySelectorAll("script[src], link[href], img[src], iframe[src]")).some((e) => (e.getAttribute("src") || e.getAttribute("href") || "").includes(needle)), "/wstg/client/res-marker.css").catch(() => false);
      let staticFlow: { source: string; sink: string } | null = null;
      if (!hit) {
        staticFlow = resourceFlow(await readScripts(ctx));
        if (!staticFlow) continue;
      }
      const path = new URL(c.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "client-resource-manipulation",
        title: `Client resource manipulation: "${c.param}" on ${path} builds a loaded resource URL`,
        detail: hit
          ? `A value in "${c.param}" was used to build the URL of a resource the page loads (confirmed: an in-scope marker URL became a script/stylesheet/image/frame source). An attacker could point the page at a resource they control. Only an in-scope marker was used.`
          : `Page script builds a resource URL from an attacker-controllable source (${staticFlow!.source} → ${staticFlow!.sink}), letting an attacker choose what the page loads. Detected by reading the script text (static heuristic).`,
        url: navUrl,
        steps: [`Open ${navUrl}`, "Inspect the page (DevTools → Network/Elements) and find the resource whose URL comes from the parameter", "Confirm an attacker-supplied URL would be loaded"],
      });
      if (!hit) ctx.note(`Client resource manipulation here is a static source->sink heuristic (${staticFlow!.source} → ${staticFlow!.sink}).`);
      return;
    }
  },
};

// ---------------------------------------------------------------- WebSocket insecure (observational)
const websocketInsecure: SecTest = {
  id: "websocket-insecure",
  title: "Insecure WebSocket Usage",
  area: "client-side",
  needs: "safe",
  weight: 0.5,
  async run(ctx, until) {
    let found = false;
    for (const c of await pages(ctx, "websocket")) {
      if (ctx.out(until)) break;
      ctx.check();
      if (!(await ctx.showInTab(c.url))) continue;
      const urls = insecureWebSockets(await readScripts(ctx));
      if (!urls.length) continue;
      const path = new URL(c.url).pathname;
      ctx.finding({
        severity: "minor",
        kind: "websocket-insecure",
        title: `Insecure WebSocket on ${path}: an unencrypted ws:// connection`,
        detail: `The page opens a WebSocket over the unencrypted ws:// scheme (${urls.map((u) => new URL(u).host).join(", ")}). Traffic on that connection can be read or modified on the network, and on an HTTPS page the browser treats it as insecure mixed content. This is observed by reading the page's WebSocket call in script text. The origin-check behaviour of the server endpoint cannot be verified from the browser.`,
        url: c.url,
        steps: [`Open ${c.url}`, "Inspect the WebSocket in DevTools → Network → WS", "Confirm the connection uses ws:// (not wss://) and move it to wss:// with an Origin check"],
      });
      found = true;
      break;
    }
    if (!found) ctx.note("WebSocket check is passive/observational (a ws:// scheme read from the page's script). No insecure WebSocket was observed, and server-side Origin checks cannot be verified from a browser.");
  },
};

// ---------------------------------------------------------------- postMessage insecure (static)
const postMessageInsecure: SecTest = {
  id: "postmessage-insecure",
  title: "Insecure Web Messaging (postMessage)",
  area: "client-side",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await pages(ctx, "postmessage")) {
      if (ctx.out(until)) return;
      ctx.check();
      if (!(await ctx.showInTab(c.url))) continue;
      const m = insecureMessaging(await readScripts(ctx));
      if (!m.wildcardSend && !m.noOriginCheck) continue;
      const problems = [m.noOriginCheck ? "a message handler that does not check event.origin" : "", m.wildcardSend ? "a postMessage(...) sent to the wildcard target origin '*'" : ""].filter(Boolean);
      const path = new URL(c.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "postmessage-insecure",
        title: `Insecure postMessage on ${path}: ${problems.join(" and ")}`,
        detail: `The page uses cross-document messaging unsafely: ${problems.join(" · ")}. ${m.noOriginCheck ? "A handler that does not verify event.origin will act on messages from any site, which can lead to DOM-XSS or data theft. " : ""}${m.wildcardSend ? "Sending with '*' leaks the message to whatever origin happens to be framed. " : ""}Detected by reading the page's script text.`,
        url: c.url,
        steps: [`Open ${c.url}`, "Review the message handler / postMessage call in the page script", "Confirm event.origin is not checked, or the target origin is '*'"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- sensitive data in web storage (not credentials)
const webStorageSensitive: SecTest = {
  id: "web-storage-sensitive",
  title: "Sensitive Data in Web Storage",
  area: "client-side",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await pages(ctx, "storage")) {
      if (ctx.out(until)) return;
      ctx.check();
      if (!(await ctx.showInTab(c.url))) continue;
      // Classify values IN the page and hand back only {store, key, kind} — no value ever leaves the page. The
      // classifier is inlined (self-contained) so it runs correctly when stringified into the page; it mirrors the
      // unit-tested clienthelpers.classifySensitiveValue. Credential-style values are left to token-in-storage.
      const hits = await ctx
        .call(() => {
          const credential = /(^|[_-])(token|jwt|auth|bearer|access|refresh|session|secret|api[_-]?key|apikey|credential|password|pwd)([_-]|$)/i;
          const luhn = (d: string) => {
            let sum = 0;
            let alt = false;
            for (let i = d.length - 1; i >= 0; i--) {
              let x = d.charCodeAt(i) - 48;
              if (alt && (x *= 2) > 9) x -= 9;
              sum += x;
              alt = !alt;
            }
            return sum % 10 === 0;
          };
          const classify = (key: string, value: string): string | null => {
            const v = (value || "").trim();
            if (!v || v.length < 4) return null;
            if (credential.test(key) || /^eyJ[\w-]+\.eyJ[\w-]+\./.test(v)) return null;
            if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) return "an email address";
            const n = Number(v);
            const stamp = (/^\d{10}$/.test(v) && n > 9.4e8 && n < 4.1e9) || (/^\d{13}$/.test(v) && n > 9.4e11 && n < 4.1e12);
            if ((/^\d+(\.\d+)?$/.test(v) && (/time|date|stamp|ts$|_at$|[a-z]At$|seen|expir|updated|created|last|since|until|ttl|age$/i.test(key) || stamp)) || /^\d{4}-\d{2}-\d{2}([T ]|$)/.test(v)) return null;
            const digits = v.replace(/[\s-]/g, "");
            if (/^\d{13,19}$/.test(digits) && luhn(digits)) return "a payment-card-like number";
            const dc = v.replace(/\D/g, "").length;
            if (/^[+(]?\d[\d\s().-]{7,15}$/.test(v) && dc >= 8 && dc <= 15 && (/phone|mobile|\btel\b|telephone|msisdn|whatsapp/i.test(key) || /[+()\s.-]/.test(v))) return "a phone number";
            if (/\b\d{1,5}\s+\w+(\s+\w+)*\s+(street|st|road|rd|avenue|ave|lane|ln|boulevard|blvd|drive|dr|court|ct|way|close|crescent)\b/i.test(v)) return "a postal address";
            if (/name|owner|customer|person|author|member|contact|user/i.test(key) && /^[A-Z][a-z]+(\s+[A-Z][a-z'.-]+)+$/.test(v) && v.length <= 60) return "a person's full name";
            return null;
          };
          const out: { store: string; key: string; kind: string }[] = [];
          for (const [name, get] of [["localStorage", () => localStorage], ["sessionStorage", () => sessionStorage]] as const) {
            try {
              const s = get();
              for (let i = 0; i < Math.min(s.length, 200); i++) {
                const key = s.key(i) || "";
                const kind = classify(key, s.getItem(key) || "");
                if (kind) out.push({ store: name, key: key.slice(0, 80), kind });
              }
            } catch {
              /* storage blocked */
            }
          }
          return out;
        })
        .catch(() => [] as { store: string; key: string; kind: string }[]);
      if (!hits.length) continue;
      const path = new URL(c.url).pathname;
      const list = hits.map((h) => `${h.store}["${h.key}"] (${h.kind})`).join(", ");
      ctx.finding({
        severity: "major",
        kind: "web-storage-sensitive",
        title: `Sensitive data in web storage on ${path}`,
        detail: `Sensitive / personal data is stored in the browser's web storage where any script on the page can read it: ${list}. This is data other than login tokens (those are covered by the v1.1 token-in-storage check). Only the key name and the KIND of data are reported — the values were classified inside the page and never read out.`,
        url: c.url,
        steps: [`Open ${c.url}`, "Inspect DevTools → Application → Local/Session Storage", `Confirm the listed keys hold personal data (${hits.map((h) => h.kind).join(", ")})`],
      });
      return;
    }
  },
};

export const clientTests: SecTest[] = [htmlInjection, domXss, iframeInjection, clientUrlRedirect, cssInjection, clientResourceManipulation, websocketInsecure, postMessageInsecure, webStorageSensitive];
