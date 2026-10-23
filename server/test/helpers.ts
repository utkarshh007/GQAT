import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { RuleBrain, type Brain } from "../src/brain.ts";
import { loadConfig, type Config } from "../src/config.ts";
import { LicenceStore, type RateLimits } from "../src/licences.ts";
import { createApp } from "../src/server.ts";
import type { PageDigest } from "../src/types.ts";

export type TestApp = {
  url: string;
  store: LicenceStore;
  server: Server;
  key: string;
  config: Config;
  close: () => Promise<void>;
};

export async function startApp(opts: { config?: Partial<Config>; rateLimits?: RateLimits; brain?: Brain; plan?: string } = {}): Promise<TestApp> {
  const config: Config = { ...loadConfig({}), databasePath: ":memory:", ...opts.config };
  const store = new LicenceStore(":memory:");
  const server = createApp({ config, store, brain: opts.brain ?? new RuleBrain(), rateLimits: opts.rateLimits, log: () => {} });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const { key } = store.issue("Test Client", opts.plan ?? "trial");
  return {
    url: `http://127.0.0.1:${port}`,
    store,
    server,
    key,
    config,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          store.close();
          resolve();
        });
      }),
  };
}

export function page(overrides: Partial<PageDigest> = {}): PageDigest {
  return {
    url: "https://app.test.example/dashboard",
    title: "Dashboard",
    text: "Welcome back. Your projects are listed below.",
    controls: [
      { id: "c1", role: "link", text: "Projects", tag: "a", href: "/projects", risky: false, box: { x: 10, y: 10, w: 80, h: 20 } },
      { id: "c2", role: "link", text: "External", tag: "a", href: "https://elsewhere.example/", risky: false, box: { x: 10, y: 40, w: 80, h: 20 } },
      { id: "c3", role: "button", text: "Delete account", tag: "button", risky: true, box: { x: 10, y: 70, w: 120, h: 30 } },
      { id: "c4", role: "button", text: "Open filters", tag: "button", risky: false, box: { x: 10, y: 110, w: 120, h: 30 } },
      { id: "c5", role: "textbox", text: "", tag: "input", inputType: "email", risky: false, box: { x: 10, y: 150, w: 200, h: 30 } },
    ],
    forms: [
      {
        id: "f1",
        fields: [
          { id: "c5", label: "Email", type: "email", required: true },
          { id: "c6", label: "Password", type: "password", required: true },
        ],
      },
    ],
    errors: [],
    ...overrides,
  };
}

export function decideBody(overrides: Record<string, unknown> = {}) {
  return { runId: "run-1", mode: "explore", goal: "", page: page(), history: [], budget: { secondsLeft: 300 }, ...overrides };
}

export async function call(app: TestApp, path: string, opts: { method?: string; body?: unknown; key?: string | null; headers?: Record<string, string>; rawBody?: string } = {}) {
  const headers: Record<string, string> = { ...opts.headers };
  if (opts.key !== null) headers.authorization = `Bearer ${opts.key ?? app.key}`;
  let body: string | undefined;
  if (opts.rawBody !== undefined) body = opts.rawBody;
  else if (opts.body !== undefined) body = JSON.stringify(opts.body);
  if (body !== undefined && !headers["content-type"]) headers["content-type"] = "application/json";
  const res = await fetch(app.url + path, { method: opts.method ?? (body !== undefined ? "POST" : "GET"), headers, body });
  const text = await res.text();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: res.status, headers: res.headers, json };
}

/** A minimal JPEG header (SOI + SOF0) with the given size, base64-encoded. */
export function fakeJpeg(width: number, height = 600): string {
  const bytes = [0xff, 0xd8, 0xff, 0xc0, 0x00, 0x11, 0x08, height >> 8, height & 255, width >> 8, width & 255, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1, 0xff, 0xd9];
  return Buffer.from(bytes).toString("base64");
}
