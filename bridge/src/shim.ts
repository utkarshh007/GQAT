// The Chrome DevTools Protocol commands and events the SpiderNetra engine uses, carried out in Firefox over WebDriver
// BiDi. The engine stays the same in every browser: it sends CDP, this translates. What Firefox cannot do (TLS
// certificate details, touch emulation, response bodies on older versions) answers with an error or an empty value,
// which the engine already treats as "not available".
import type { Bidi } from "./bidi.ts";

export type CdpEvent = (method: string, params: any) => void;
type RemoteHeader = { name: string; value: { type: string; value: string } };

const headersObj = (h: RemoteHeader[] = []) => Object.fromEntries(h.map((x) => [x.name, x.value?.value ?? ""]));
const headersList = (h: { name: string; value: string }[]) => h.map((x) => ({ name: x.name, value: { type: "string", value: String(x.value) } }));

// Firefox network error names, as the engine knows them from Chrome (it recognises outages and blocked requests).
const NET_ERRORS: [RegExp, string][] = [
  [/UNKNOWN_HOST|NAME_NOT_RESOLVED/i, "net::ERR_NAME_NOT_RESOLVED"],
  [/CONNECTION_REFUSED/i, "net::ERR_CONNECTION_REFUSED"],
  [/NET_TIMEOUT|TIMED_?OUT/i, "net::ERR_CONNECTION_TIMED_OUT"],
  [/NET_RESET|CONNECTION_RESET/i, "net::ERR_CONNECTION_RESET"],
  [/NET_INTERRUPT/i, "net::ERR_CONNECTION_CLOSED"],
  [/OFFLINE/i, "net::ERR_INTERNET_DISCONNECTED"],
  [/BINDING_ABORTED|NS_ERROR_ABORT/i, "net::ERR_ABORTED"],
  [/BLOCKED|NS_ERROR_FAILURE.*intercept/i, "net::ERR_BLOCKED_BY_CLIENT"],
  [/SSL|SEC_ERROR|CERT/i, "net::ERR_CERT_INVALID"],
];
const netError = (text: string) => NET_ERRORS.find(([re]) => re.test(text))?.[1] ?? `net::ERR_FAILED (${text})`;

// Keys the engine presses, as WebDriver key values.
const KEY_VALUES: Record<string, string> = {
  Enter: "", Tab: "", Escape: "", Backspace: "", Delete: "", Space: " ", " ": " ",
  ArrowLeft: "", ArrowUp: "", ArrowRight: "", ArrowDown: "", Home: "", End: "",
  PageUp: "", PageDown: "", Shift: "", Control: "", Alt: "", Meta: "",
};

/** The CDP resource type of a BiDi request (Chrome's names: Document, XHR, Fetch, Script, Stylesheet, Image, …). */
function resourceType(req: any, initiator: any): string {
  const dest = req.destination ?? "";
  if (dest === "document" || dest === "iframe" || dest === "frame") return "Document";
  if (initiator?.type === "script" && dest === "") return req.initiatorType === "xmlhttprequest" ? "XHR" : "Fetch";
  if (req.initiatorType === "xmlhttprequest") return "XHR";
  if (req.initiatorType === "fetch" || req.initiatorType === "beacon") return "Fetch";
  const map: Record<string, string> = { script: "Script", style: "Stylesheet", image: "Image", font: "Font", audio: "Media", video: "Media", track: "Media", manifest: "Manifest", worker: "Other" };
  if (map[dest]) return map[dest]!;
  return dest === "" ? "Fetch" : "Other";
}

export class FirefoxPage {
  private top = "";
  private emit: CdpEvent = () => {};
  private interceptTypes: Set<string> | null = null;
  private interceptId: string | null = null;
  private collector: string | null = null;
  private redirects = new Map<string, { url: string; status: number; headers: Record<string, string> }>();
  private types = new Map<string, string>();
  // BiDi steps back and forward but has no history list: keep one, as Chrome's Page.getNavigationHistory gives it.
  private history: { id: number; url: string }[] = [];
  private historyIndex = -1;
  private historySeq = 0;
  private traversing = false;
  private loaderSeq = 0;
  private dialogOpen = false;

  private readonly bidi: Bidi;

  constructor(bidi: Bidi) {
    this.bidi = bidi;
  }

  async start(onEvent: CdpEvent): Promise<void> {
    this.emit = onEvent;
    const tree = await this.bidi.send("browsingContext.getTree", { maxDepth: 0 });
    this.top = tree.contexts[0].context;
    await this.bidi.send("browsingContext.activate", { context: this.top }).catch(() => {});
    this.bidi.on((m, p) => this.onBidi(m, p));
    await this.bidi.send("session.subscribe", {
      events: ["browsingContext.navigationStarted", "browsingContext.domContentLoaded", "browsingContext.load", "browsingContext.navigationAborted", "browsingContext.navigationFailed", "browsingContext.fragmentNavigated", "browsingContext.historyUpdated", "browsingContext.userPromptOpened", "browsingContext.contextDestroyed", "log.entryAdded", "network.beforeRequestSent", "network.responseCompleted", "network.fetchError"],
    }).catch(async () => {
      // Older Firefox: subscribe without the events it does not know.
      await this.bidi.send("session.subscribe", { events: ["browsingContext", "log.entryAdded", "network.beforeRequestSent", "network.responseCompleted", "network.fetchError"] });
    });
    // Response bodies (Firefox 141+); without it the body checks say the body is not available.
    const c = await this.bidi.send("network.addDataCollector", { dataTypes: ["response"], maxEncodedDataSize: 2_000_000 }).catch(() => null);
    this.collector = c?.collector ?? null;
  }

  // ---------------------------------------------------------------- events: BiDi → CDP

  private onBidi(method: string, p: any): void {
    const isTop = p?.context === this.top;
    switch (method) {
      case "browsingContext.navigationStarted":
        if (isTop) this.emit("Page.frameStartedLoading", { frameId: this.top });
        break;
      case "browsingContext.domContentLoaded":
        if (isTop) {
          this.recordHistory(p.url);
          this.emit("Page.frameNavigated", { frame: { id: this.top, url: p.url, loaderId: `l${this.loaderSeq}` } });
          this.emit("Page.domContentEventFired", { timestamp: Date.now() / 1000 });
        }
        break;
      case "browsingContext.load":
        if (isTop) {
          this.emit("Page.loadEventFired", { timestamp: Date.now() / 1000 });
          this.emit("Page.frameStoppedLoading", { frameId: this.top });
        }
        break;
      // A navigation that was blocked, replaced or failed never fires "load": the frame has stopped loading all the
      // same (otherwise the engine would think the page is still loading and wait on every later step).
      case "browsingContext.navigationAborted":
      case "browsingContext.navigationFailed":
        if (isTop) this.emit("Page.frameStoppedLoading", { frameId: this.top });
        break;
      case "browsingContext.fragmentNavigated":
      case "browsingContext.historyUpdated":
        if (isTop) {
          this.recordHistory(p.url);
          this.emit("Page.navigatedWithinDocument", { frameId: this.top, url: p.url });
        }
        break;
      case "browsingContext.userPromptOpened":
        if (isTop) {
          this.dialogOpen = true;
          this.emit("Page.javascriptDialogOpening", { type: p.type, message: p.message ?? "", defaultPrompt: p.defaultValue ?? "" });
        }
        break;
      case "browsingContext.contextDestroyed":
        if (p.context === this.top) this.emit("Inspector.detached", { reason: "target_closed" });
        break;
      case "log.entryAdded":
        this.onLog(p);
        break;
      case "network.beforeRequestSent":
        void this.onRequest(p);
        break;
      case "network.responseCompleted":
        this.onResponse(p);
        break;
      case "network.fetchError":
        this.emit("Network.loadingFailed", { requestId: p.request.request, type: this.types.get(p.request.request) ?? "Other", errorText: netError(p.errorText ?? ""), canceled: /BINDING_ABORTED/i.test(p.errorText ?? "") });
        this.types.delete(p.request.request);
        break;
    }
  }

  private onLog(p: any): void {
    if (p.type === "javascript" && p.level === "error") {
      const frames = p.stackTrace?.callFrames ?? [];
      const top = frames[0];
      const stack = frames.slice(0, 4).map((f: any) => `    at ${f.functionName || "<anonymous>"} (${f.url}:${f.lineNumber + 1}:${f.columnNumber + 1})`).join("\n");
      this.emit("Runtime.exceptionThrown", { timestamp: p.timestamp, exceptionDetails: { text: p.text, url: top?.url, lineNumber: top?.lineNumber, columnNumber: top?.columnNumber, exception: { description: stack ? `${p.text}\n${stack}` : p.text } } });
    } else if (p.type === "console" && (p.method === "error" || p.method === "assert")) {
      this.emit("Runtime.consoleAPICalled", { type: p.method, args: [{ type: "string", value: p.text }], timestamp: p.timestamp });
    }
  }

  private async onRequest(p: any): Promise<void> {
    const id: string = p.request.request;
    const type = resourceType(p.request, p.initiator);
    this.types.set(id, type);
    if (this.types.size > 5000) this.types.delete(this.types.keys().next().value!);
    const prev = this.redirects.get(id);
    this.redirects.delete(id);
    const request = { url: p.request.url, method: p.request.method, headers: headersObj(p.request.headers) };
    this.emit("Network.requestWillBeSent", { requestId: id, type, frameId: p.context ?? this.top, request, ...(prev && p.redirectCount > 0 ? { redirectResponse: { url: prev.url, status: prev.status, headers: prev.headers } } : {}) });
    if (!p.isBlocked) return;
    // Paused by our intercept: types the engine did not ask for continue at once; the rest go to the engine.
    if (!this.interceptTypes || !this.interceptTypes.has(type)) {
      await this.bidi.send("network.continueRequest", { request: id }).catch(() => {});
      return;
    }
    this.emit("Fetch.requestPaused", { requestId: id, request, resourceType: type, frameId: p.context ?? this.top });
  }

  private onResponse(p: any): void {
    const id: string = p.request.request;
    const r = p.response;
    const headers = headersObj(r.headers);
    const type = this.types.get(id) ?? "Other";
    if (r.status >= 300 && r.status < 400 && Object.keys(headers).some((k) => k.toLowerCase() === "location")) {
      // A followed redirect: Chrome reports it with the next request, not as a response. A redirect nobody follows
      // (fetch with redirect: "manual") has no next request: after a moment it is the final response, as in Chrome.
      this.redirects.set(id, { url: r.url, status: r.status, headers });
      setTimeout(() => {
        if (!this.redirects.has(id)) return;
        this.redirects.delete(id);
        this.finish(id, type, p.context, r, headers);
      }, 400);
      return;
    }
    this.finish(id, type, p.context, r, headers);
  }

  private finish(id: string, type: string, context: string | undefined, r: any, headers: Record<string, string>): void {
    const mime = r.mimeType ?? headers["content-type"] ?? headers["Content-Type"] ?? "";
    this.emit("Network.responseReceived", { requestId: id, type, frameId: context ?? this.top, response: { url: r.url, status: r.status, statusText: r.statusText ?? "", headers, mimeType: String(mime).split(";")[0]!.trim(), protocol: r.protocol ?? "" } });
    this.emit("Network.loadingFinished", { requestId: id, encodedDataLength: r.bytesReceived ?? r.content?.size ?? 0 });
    this.types.delete(id);
  }

  private recordHistory(url: string): void {
    if (this.traversing) {
      this.traversing = false;
      return;
    }
    if (this.history[this.historyIndex]?.url === url) return;
    this.history = this.history.slice(0, this.historyIndex + 1);
    this.history.push({ id: ++this.historySeq, url });
    this.historyIndex = this.history.length - 1;
  }

  // ---------------------------------------------------------------- commands: CDP → BiDi

  async send(method: string, params: any = {}): Promise<any> {
    const ctx = this.top;
    switch (method) {
      case "Page.enable":
      case "Runtime.enable":
      case "Network.enable":
      case "Log.enable":
      case "Page.setInterceptFileChooserDialog":
        return {};

      case "Page.getFrameTree": {
        const t = await this.bidi.send("browsingContext.getTree", { root: ctx, maxDepth: 0 });
        return { frameTree: { frame: { id: ctx, url: t.contexts[0]?.url ?? "about:blank" } } };
      }

      case "Page.navigate": {
        // Only the #fragment changes: the same document scrolls, no new page loads (no load event). Chrome then answers
        // without a loaderId, which tells the engine not to wait for one.
        const now = (await this.bidi.send("browsingContext.getTree", { root: ctx, maxDepth: 0 }).catch(() => null))?.contexts?.[0]?.url ?? "";
        const sameDocument = (() => {
          try {
            const a = new URL(now);
            const b = new URL(params.url);
            return b.hash !== "" && a.origin + a.pathname + a.search === b.origin + b.pathname + b.search;
          } catch {
            return false;
          }
        })();
        const loaderId = `l${++this.loaderSeq}`;
        try {
          await this.bidi.send("browsingContext.navigate", { context: ctx, url: params.url, wait: sameDocument ? "none" : "interactive" });
          return sameDocument ? { frameId: ctx } : { frameId: ctx, loaderId };
        } catch (e) {
          const text = (e as Error).message;
          // A navigation we blocked (out of scope, unsafe) or one replaced by a newer one is not a failure of the site.
          if (/aborted|NS_BINDING_ABORTED/i.test(text)) return { frameId: ctx, loaderId, errorText: "net::ERR_ABORTED" };
          return { frameId: ctx, errorText: netError(text) };
        }
      }

      case "Page.reload":
        await this.bidi.send("browsingContext.reload", { context: ctx, wait: "none" });
        return {};

      case "Page.getNavigationHistory":
        return { currentIndex: Math.max(0, this.historyIndex), entries: this.history.length ? this.history.map((h) => ({ ...h, title: "" })) : [{ id: 0, url: "about:blank", title: "" }] };

      case "Page.navigateToHistoryEntry": {
        const to = this.history.findIndex((h) => h.id === params.entryId);
        if (to < 0) throw new Error("no such history entry");
        const delta = to - this.historyIndex;
        if (!delta) return {};
        this.traversing = true;
        this.historyIndex = to;
        await this.bidi.send("browsingContext.traverseHistory", { context: ctx, delta });
        return {};
      }

      case "Page.handleJavaScriptDialog":
        this.dialogOpen = false;
        await this.bidi.send("browsingContext.handleUserPrompt", { context: ctx, accept: !!params.accept, ...(params.promptText ? { userText: params.promptText } : {}) });
        return {};

      case "Page.addScriptToEvaluateOnNewDocument": {
        const r = await this.bidi.send("script.addPreloadScript", { functionDeclaration: `() => { ${params.source} }` });
        return { identifier: r.script };
      }

      case "Page.getLayoutMetrics": {
        const v = await this.evaluateValue(`({ w: window.visualViewport ? visualViewport.width : innerWidth, h: window.visualViewport ? visualViewport.height : innerHeight, x: scrollX, y: scrollY, cw: document.documentElement ? document.documentElement.scrollWidth : innerWidth, ch: document.documentElement ? document.documentElement.scrollHeight : innerHeight })`);
        const vv = { clientWidth: v.w, clientHeight: v.h, pageX: v.x, pageY: v.y, offsetX: 0, offsetY: 0, scale: 1, zoom: 1 };
        return { cssVisualViewport: vv, visualViewport: vv, cssLayoutViewport: { clientWidth: v.w, clientHeight: v.h, pageX: v.x, pageY: v.y }, cssContentSize: { x: 0, y: 0, width: v.cw, height: v.ch } };
      }

      case "Page.captureScreenshot": {
        const jpeg = params.format === "jpeg";
        const clip = params.clip ? { type: "box", x: params.clip.x, y: params.clip.y, width: params.clip.width, height: params.clip.height } : undefined;
        const r = await this.bidi.send("browsingContext.captureScreenshot", { context: ctx, origin: clip ? "document" : "viewport", format: jpeg ? { type: "image/jpeg", quality: (params.quality ?? 80) / 100 } : { type: "image/png" }, ...(clip ? { clip } : {}) });
        return { data: r.data };
      }

      case "Page.printToPDF": {
        const r = await this.bidi.send("browsingContext.print", { context: ctx, background: !!params.printBackground, ...(params.paperWidth ? { page: { width: params.paperWidth * 2.54, height: params.paperHeight * 2.54 } } : {}) });
        return { data: r.data };
      }

      case "Page.setDocumentContent":
        await this.evaluateValue(`(() => { document.open(); document.write(${JSON.stringify(params.html)}); document.close(); return true; })()`);
        return {};

      case "Runtime.evaluate":
        return this.evaluate(params.expression, params.awaitPromise !== false);

      case "Input.dispatchMouseEvent":
        return this.mouse(params);

      case "Input.insertText": {
        const chars = [...String(params.text ?? "")];
        // In chunks: one action list per 200 characters keeps each command small.
        for (let i = 0; i < chars.length; i += 200) {
          const actions = chars.slice(i, i + 200).flatMap((c) => [{ type: "keyDown", value: c }, { type: "keyUp", value: c }]);
          await this.bidi.send("input.performActions", { context: ctx, actions: [{ type: "key", id: "kbd", actions }] });
        }
        return {};
      }

      case "Input.dispatchKeyEvent": {
        if (params.type === "char") return {};
        const value = KEY_VALUES[params.key] ?? (params.text || params.key || "");
        if (!value) return {};
        await this.bidi.send("input.performActions", { context: ctx, actions: [{ type: "key", id: "kbd", actions: [{ type: params.type === "keyUp" ? "keyUp" : "keyDown", value }] }] });
        return {};
      }

      case "Emulation.setDeviceMetricsOverride":
        await this.bidi.send("browsingContext.setViewport", { context: ctx, viewport: { width: Math.round(params.width), height: Math.round(params.height) }, devicePixelRatio: params.deviceScaleFactor || 1 });
        return {};

      case "Emulation.clearDeviceMetricsOverride":
        await this.bidi.send("browsingContext.setViewport", { context: ctx, viewport: null, devicePixelRatio: null }).catch(() => this.bidi.send("browsingContext.setViewport", { context: ctx, viewport: { width: 1366, height: 768 } }));
        return {};

      case "Emulation.setUserAgentOverride":
        await this.bidi.send("emulation.setUserAgentOverride", { userAgent: params.userAgent || null, contexts: [ctx] });
        return {};

      case "Emulation.setTouchEmulationEnabled":
        await this.bidi.send("emulation.setTouchOverride", { maxTouchPoints: params.enabled ? params.maxTouchPoints ?? 5 : null, contexts: [ctx] });
        return {};

      case "Network.setCacheDisabled":
        await this.bidi.send("network.setCacheBehavior", { cacheBehavior: params.cacheDisabled ? "bypass" : "default", contexts: [ctx] });
        return {};

      case "Network.getResponseBody": {
        if (!this.collector) throw new Error("response bodies need Firefox 141 or newer");
        const r = await this.bidi.send("network.getData", { dataType: "response", request: params.requestId, collector: this.collector });
        return { body: r.bytes?.value ?? "", base64Encoded: r.bytes?.type === "base64" };
      }

      case "Network.getCookies":
        return { cookies: await this.cookies(params.urls ?? []) };

      case "Network.setCookies":
        for (const c of params.cookies ?? []) {
          await this.bidi.send("storage.setCookie", {
            cookie: { name: c.name, value: { type: "string", value: c.value }, domain: c.domain ?? new URL(c.url).hostname, path: c.path ?? "/", httpOnly: !!c.httpOnly, secure: !!c.secure, sameSite: (c.sameSite ?? "lax").toLowerCase(), ...(c.expires && c.expires > 0 ? { expiry: Math.round(c.expires) } : {}) },
          });
        }
        return {};

      case "Network.deleteCookies":
        await this.bidi.send("storage.deleteCookies", { filter: { name: params.name, ...(params.domain ? { domain: params.domain } : {}), ...(params.path ? { path: params.path } : {}) } });
        return {};

      case "Storage.clearDataForOrigin": {
        const host = new URL(params.origin).hostname;
        await this.bidi.send("storage.deleteCookies", { filter: { domain: host } }).catch(() => {});
        await this.bidi.send("storage.deleteCookies", { filter: { domain: `.${host}` } }).catch(() => {});
        // Page storage can only be cleared from a page of that origin.
        await this.evaluateValue(`(() => { if (location.origin !== ${JSON.stringify(params.origin)}) return false; try { localStorage.clear(); sessionStorage.clear(); } catch (e) {} return true; })()`).catch(() => {});
        return {};
      }

      case "Fetch.enable": {
        this.interceptTypes = new Set((params.patterns ?? []).map((p: any) => p.resourceType).filter(Boolean));
        if (!this.interceptId) {
          const r = await this.bidi.send("network.addIntercept", { phases: ["beforeRequestSent"], contexts: [ctx] });
          this.interceptId = r.intercept;
        }
        return {};
      }

      case "Fetch.continueRequest":
        await this.bidi.send("network.continueRequest", { request: params.requestId, ...(params.headers ? { headers: headersList(params.headers) } : {}), ...(params.method ? { method: params.method } : {}) });
        return {};

      case "Fetch.failRequest":
        await this.bidi.send("network.failRequest", { request: params.requestId });
        return {};

      default:
        throw new Error(`${method} is not available in Firefox`);
    }
  }

  /** Runtime.evaluate with returnByValue: the value travels as JSON, so it arrives exactly as Chrome would return it. */
  private async evaluate(expression: string, awaitPromise: boolean): Promise<any> {
    const wrapped = `(async () => { const __v = ${awaitPromise ? "await " : ""}(${expression}\n); if (__v === undefined) return "u"; try { return "j" + JSON.stringify(__v); } catch (e) { return "j{}"; } })()`;
    const r = await this.bidi.send("script.evaluate", { expression: wrapped, target: { context: this.top }, awaitPromise: true, userActivation: true, resultOwnership: "none" });
    if (r.type === "exception") {
      const text = r.exceptionDetails?.text ?? "error";
      return { result: { type: "undefined" }, exceptionDetails: { text, exception: { description: text } } };
    }
    const s = String(r.result?.value ?? "u");
    if (s === "u") return { result: { type: "undefined" } };
    const value = JSON.parse(s.slice(1));
    return { result: { type: value === null ? "object" : typeof value, value } };
  }

  private async evaluateValue(expression: string): Promise<any> {
    const r = await this.evaluate(expression, true);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
    return r.result.value;
  }

  private async mouse(p: any): Promise<any> {
    const ctx = this.top;
    const x = Math.max(0, Math.round(p.x));
    const y = Math.max(0, Math.round(p.y));
    if (p.type === "mouseWheel") {
      await this.bidi.send("input.performActions", { context: ctx, actions: [{ type: "wheel", id: "wheel", actions: [{ type: "scroll", x, y, deltaX: Math.round(p.deltaX ?? 0), deltaY: Math.round(p.deltaY ?? 0) }] }] });
      return {};
    }
    const move = { type: "pointerMove", x, y, origin: "viewport", duration: 0 };
    const button = p.button === "right" ? 2 : p.button === "middle" ? 1 : 0;
    const actions = p.type === "mousePressed" ? [move, { type: "pointerDown", button }] : p.type === "mouseReleased" ? [move, { type: "pointerUp", button }] : [move];
    await this.bidi.send("input.performActions", { context: ctx, actions: [{ type: "pointer", id: "mouse", parameters: { pointerType: "mouse" }, actions }] });
    return {};
  }

  private async cookies(urls: string[]): Promise<any[]> {
    const hosts = new Set(urls.map((u) => { try { return new URL(u).hostname; } catch { return ""; } }).filter(Boolean));
    const r = await this.bidi.send("storage.getCookies", {});
    const matches = (domain: string) => [...hosts].some((h) => h === domain.replace(/^\./, "") || h.endsWith(domain.startsWith(".") ? domain : `.${domain}`));
    return (r.cookies ?? [])
      .filter((c: any) => !hosts.size || matches(c.domain))
      .map((c: any) => {
        const value = c.value?.type === "base64" ? Buffer.from(c.value.value, "base64").toString() : (c.value?.value ?? "");
        const sameSite = c.sameSite === "strict" ? "Strict" : c.sameSite === "lax" ? "Lax" : c.sameSite === "none" ? "None" : undefined;
        return { name: c.name, value, domain: c.domain, path: c.path, expires: c.expiry ?? -1, httpOnly: !!c.httpOnly, secure: !!c.secure, session: c.expiry === undefined, size: c.size ?? c.name.length + value.length, ...(sameSite ? { sameSite } : {}) };
      });
  }
}
