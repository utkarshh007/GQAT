// Firefox: the engine's page connection through the SpiderNetra Bridge, a companion program started over native
// messaging. Firefox gives extensions no DevTools protocol, so the Bridge opens a dedicated Firefox window, drives it
// over WebDriver BiDi and answers the engine's DevTools commands (see bridge/src/shim.ts). Same CdpTransport as Chrome.
import type { CdpTransport } from "./engine/session.ts";

export const BRIDGE_NAME = "spidernetra_bridge";

export class BridgeMissingError extends Error {}

type Reply = { resolve: (v: any) => void; reject: (e: Error) => void };

/** Starts the Bridge, opens `url` in its scan window and returns the page as a CdpTransport. */
export async function bridgeTransport(url: string): Promise<CdpTransport> {
  let port: chrome.runtime.Port;
  try {
    port = chrome.runtime.connectNative(BRIDGE_NAME);
  } catch (e) {
    throw new BridgeMissingError((e as Error).message);
  }
  let nextId = 1;
  let gone: string | null = null;
  const pending = new Map<number, Reply>();
  const parts = new Map<number, string[]>();
  const handlers = new Set<(m: string, p: any) => void>();

  const settle = (m: any) => {
    const p = pending.get(m.id);
    if (!p) return;
    pending.delete(m.id);
    if (m.error) p.reject(new Error(m.error));
    else p.resolve(m.result);
  };
  port.onMessage.addListener((m: any) => {
    if (m.part) {
      // A reply over 1 MB arrives in pieces.
      const list = parts.get(m.part.id) ?? new Array<string>(m.part.n);
      list[m.part.i] = m.part.data;
      parts.set(m.part.id, list);
      if (list.filter((x) => x !== undefined).length === m.part.n) {
        parts.delete(m.part.id);
        settle(JSON.parse(list.join("")));
      }
      return;
    }
    if (m.ev) {
      for (const h of handlers) h(m.ev, m.params ?? {});
      return;
    }
    settle(m);
  });
  port.onDisconnect.addListener((closed: any) => {
    // Chrome reports the reason in runtime.lastError, Firefox on the port.
    const why: string = chrome.runtime.lastError?.message ?? closed?.error?.message ?? "the SpiderNetra Bridge stopped";
    gone = why;
    for (const p of pending.values()) p.reject(new Error(why));
    pending.clear();
    for (const h of handlers) h("Inspector.detached", { reason: "bridge_closed" });
  });

  const request = <T>(msg: Record<string, unknown>): Promise<T> => {
    if (gone) return Promise.reject(new Error(gone));
    const id = nextId++;
    return new Promise<T>((resolve, reject) => {
      pending.set(id, { resolve, reject });
      port.postMessage({ id, ...msg });
    });
  };

  try {
    await request({ t: "hello" });
  } catch (e) {
    port.disconnect();
    // Firefox reports a missing or unregistered native application as a disconnect.
    throw new BridgeMissingError((e as Error).message);
  }
  await request({ t: "open", url });

  return {
    send: <T>(method: string, params?: Record<string, unknown>) => request<T>({ t: "send", method, params: params ?? {} }),
    onEvent(h) {
      handlers.add(h);
      return () => handlers.delete(h);
    },
    async detach() {
      if (!gone) {
        try {
          port.postMessage({ t: "close" });
        } catch {
          /* already gone */
        }
        // Give the Bridge a moment to close the scan window before the port goes.
        await new Promise((r) => setTimeout(r, 300));
        port.disconnect();
      }
    },
  };
}
