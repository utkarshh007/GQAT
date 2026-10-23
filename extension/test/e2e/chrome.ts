// Minimal Chrome launcher + CDP client over --remote-debugging-pipe (needed for Extensions.loadUnpacked: branded
// Chrome 137+ ignores --load-extension). Flat sessions; no dependencies.
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Readable, Writable } from "node:stream";

export const CHROME = process.env.CHROME_PATH ?? "C:/Program Files/Google/Chrome/Application/chrome.exe";

type Pending = { resolve: (v: any) => void; reject: (e: Error) => void; method: string };

export class Browser {
  private proc: ChildProcess;
  private out: Writable;
  private nextId = 0;
  private pending = new Map<number, Pending>();
  private listeners = new Set<(method: string, params: any, sessionId?: string) => void>();
  readonly profile: string;

  private constructor(proc: ChildProcess, profile: string) {
    this.proc = proc;
    this.profile = profile;
    this.out = proc.stdio[3] as Writable;
    const input = proc.stdio[4] as Readable;
    let buf = "";
    input.on("data", (d: Buffer) => {
      buf += d.toString("utf8");
      let i: number;
      while ((i = buf.indexOf("\0")) >= 0) {
        const msg = JSON.parse(buf.slice(0, i));
        buf = buf.slice(i + 1);
        if (msg.id !== undefined) {
          const p = this.pending.get(msg.id);
          if (!p) continue;
          this.pending.delete(msg.id);
          if (msg.error) p.reject(new Error(`${p.method}: ${msg.error.message}`));
          else p.resolve(msg.result);
        } else for (const l of this.listeners) l(msg.method, msg.params, msg.sessionId);
      }
    });
  }

  static async launch(opts: { headless?: boolean } = {}): Promise<Browser> {
    const profile = mkdtempSync(join(tmpdir(), "netras-e2e-"));
    const args = [
      ...(opts.headless === false ? [] : ["--headless=new"]),
      "--remote-debugging-pipe",
      "--enable-unsafe-extension-debugging",
      `--user-data-dir=${profile}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "--disable-sync",
      "--window-size=1366,900",
      "about:blank",
    ];
    const proc = spawn(CHROME, args, { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"] });
    proc.stderr?.on("data", () => {});
    const b = new Browser(proc, profile);
    await b.send("Browser.getVersion");
    return b;
  }

  send<T = any>(method: string, params: Record<string, unknown> = {}, sessionId?: string): Promise<T> {
    const id = ++this.nextId;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.out.write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }) + "\0");
    });
  }

  on(l: (method: string, params: any, sessionId?: string) => void): () => void {
    this.listeners.add(l);
    return () => this.listeners.delete(l);
  }

  async newPage(url: string, newWindow = false): Promise<Page> {
    const { targetId } = await this.send<{ targetId: string }>("Target.createTarget", { url, newWindow });
    const { sessionId } = await this.send<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
    const p = new Page(this, targetId, sessionId);
    await p.send("Page.enable");
    await p.send("Runtime.enable");
    return p;
  }

  async close(): Promise<void> {
    try {
      await Promise.race([this.send("Browser.close"), new Promise((r) => setTimeout(r, 3000))]);
    } catch {
      /* already gone */
    }
    this.proc.kill();
    await new Promise((r) => setTimeout(r, 500));
    try {
      rmSync(this.profile, { recursive: true, force: true });
    } catch {
      /* Chrome may still hold files on Windows */
    }
  }
}

export class Page {
  readonly browser: Browser;
  readonly targetId: string;
  readonly sessionId: string;
  constructor(browser: Browser, targetId: string, sessionId: string) {
    this.browser = browser;
    this.targetId = targetId;
    this.sessionId = sessionId;
  }

  send<T = any>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    return this.browser.send<T>(method, params, this.sessionId);
  }

  async eval<T>(expression: string): Promise<T> {
    const r = await this.send<any>("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value as T;
  }

  async goto(url: string): Promise<void> {
    const loaded = new Promise<void>((resolve) => {
      const off = this.browser.on((m, _p, sid) => {
        if (sid === this.sessionId && m === "Page.loadEventFired") {
          off();
          resolve();
        }
      });
      setTimeout(() => {
        off();
        resolve();
      }, 15000);
    });
    await this.send("Page.navigate", { url });
    await loaded;
  }

  async screenshot(): Promise<Buffer> {
    const r = await this.send<{ data: string }>("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    return Buffer.from(r.data, "base64");
  }
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
