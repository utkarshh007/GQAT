// A WebDriver BiDi client over the WebSocket Firefox opens with --remote-debugging-port (Node's built-in WebSocket).
// Commands are {id, method, params} answered by {id, type: "success", result} or {id, type: "error", error, message};
// events are {type: "event", method, params}.

export type BidiEvent = (method: string, params: any) => void;

export class BidiError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.code = code;
  }
}

export class Bidi {
  private nextId = 1;
  private pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>();
  private listeners = new Set<BidiEvent>();
  private closed = false;
  onClose: () => void = () => {};

  private readonly ws: WebSocket;

  private constructor(ws: WebSocket) {
    this.ws = ws;
    ws.addEventListener("message", (e) => this.receive(String(e.data)));
    ws.addEventListener("close", () => {
      this.closed = true;
      for (const p of this.pending.values()) p.reject(new Error("Firefox closed the automation connection"));
      this.pending.clear();
      this.onClose();
    });
  }

  /** Connects to ws://host:port/session and starts a session; prompts (alert/confirm) are left for us to handle. */
  static async connect(url: string): Promise<Bidi> {
    const ws = new WebSocket(url);
    await new Promise<void>((resolve, reject) => {
      ws.addEventListener("open", () => resolve(), { once: true });
      ws.addEventListener("error", () => reject(new Error(`could not connect to Firefox at ${url}`)), { once: true });
    });
    const b = new Bidi(ws);
    await b.send("session.new", { capabilities: { alwaysMatch: { acceptInsecureCerts: true, unhandledPromptBehavior: { default: "ignore" } } } });
    return b;
  }

  send<T = any>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    if (this.closed) return Promise.reject(new Error("Firefox is not connected"));
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  on(fn: BidiEvent): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  close(): void {
    try {
      this.ws.close();
    } catch {
      /* already closed */
    }
  }

  private receive(raw: string): void {
    let m: any;
    try {
      m = JSON.parse(raw);
    } catch {
      return;
    }
    if (m.type === "event") {
      for (const l of this.listeners) {
        try {
          l(m.method, m.params);
        } catch {
          /* a listener's fault must not stop the others */
        }
      }
      return;
    }
    const p = this.pending.get(m.id);
    if (!p) return;
    this.pending.delete(m.id);
    if (m.type === "success") p.resolve(m.result);
    else p.reject(new BidiError(m.error ?? "unknown error", m.message ?? ""));
  }
}
