// HTTP layer: routing, CORS, auth, rate limits, body limit, validation, metering. node:http only.
import { createServer as createHttpServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { z } from "zod";
import type { Brain, Logger } from "./brain.ts";
import type { Config } from "./config.ts";
import { portalRoutes } from "./portal/http.ts";
import type { Portal } from "./portal/portal.ts";
import type { Notifier } from "./portal/notify.ts";
import type { Mailer } from "./mailer.ts";
import { DEFAULT_RATE_LIMITS, RateLimiter, Store, type MeterKind, type RateLimits } from "./store.ts";
import {
  DecideRequestSchema,
  formatZodError,
  JudgeRequestSchema,
  normaliseScreenshot,
  ReportRequestSchema,
} from "./types.ts";

export const VERSION = "0.1.0";

export type AppDeps = {
  config: Config;
  store: Store;
  brain: Brain;
  rateLimits?: RateLimits;
  log?: Logger;
  /** The operations portal (/portal and /api/v1/*); omitted, those paths answer 404. */
  portal?: Portal;
  /** Account emails (welcome, sign-in alerts, operator notices); unset: none are sent. */
  notifier?: Notifier;
  /** The shared mailer, so the portal can email a password-reset link; unset: links are shown, never sent. */
  mailer?: Mailer;
};

class HttpError extends Error {
  readonly status: number;
  readonly headers: Record<string, string>;
  constructor(status: number, message: string, headers: Record<string, string> = {}) {
    super(message);
    this.status = status;
    this.headers = headers;
  }
}

// Chrome and other Chromium browsers: chrome-extension://<32 letters a–p>. Firefox: moz-extension://<a UUID chosen per
// installation> (ALLOWED_EXTENSION_IDS can list that UUID).
const EXTENSION_ORIGIN = /^(?:chrome-extension:\/\/([a-p]{32})|moz-extension:\/\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))$/;

export function isAllowedOrigin(origin: string, allowedIds: string[]): boolean {
  const m = EXTENSION_ORIGIN.exec(origin);
  if (!m) return false;
  return allowedIds.length === 0 || allowedIds.includes((m[1] ?? m[2])!);
}

type Route = { method: "GET" | "POST"; limiter: keyof RateLimits; handler: (ctx: Ctx) => Promise<unknown> };
/** The signed-in account calling the AI brain. */
type Caller = { userId: string };
type Ctx = { req: IncomingMessage; caller: Caller; body: unknown };

export function createApp(deps: AppDeps): Server {
  const { config, store, brain } = deps;
  const log = deps.log ?? ((e) => console.log(JSON.stringify({ t: new Date().toISOString(), ...e })));
  const limits = deps.rateLimits ?? DEFAULT_RATE_LIMITS;
  const limiters = Object.fromEntries(
    Object.entries(limits).map(([k, v]) => [k, new RateLimiter(v.rate, v.burst)]),
  ) as Record<keyof RateLimits, RateLimiter>;

  const meter = (caller: Caller, kind: MeterKind, runId: string) => {
    const r = store.meter(caller.userId, kind, runId);
    if (!r.ok) throw new HttpError(402, r.error);
  };

  const validate = <T,>(schema: z.ZodType<T>, body: unknown): T => {
    const parsed = schema.safeParse(body);
    if (!parsed.success) throw new HttpError(400, formatZodError(parsed.error));
    return parsed.data;
  };

  const routes: Record<string, Route> = {
    "/v1/decide": {
      method: "POST",
      limiter: "decide",
      handler: async ({ caller, body }) => {
        const input = validate(DecideRequestSchema, body);
        meter(caller, "decide", input.runId);
        return brain.decide(input);
      },
    },
    "/v1/judge": {
      method: "POST",
      limiter: "judge",
      handler: async ({ caller, body }) => {
        const input = validate(JudgeRequestSchema, body);
        let screenshotBase64: string | undefined;
        if (input.screenshot !== undefined) {
          const shot = normaliseScreenshot(input.screenshot);
          if (!shot.ok) throw new HttpError(400, `invalid request: ${shot.error}`);
          screenshotBase64 = shot.base64;
        }
        meter(caller, "judge", input.runId);
        return brain.judge({ ...input, screenshotBase64 });
      },
    },
    "/v1/report": {
      method: "POST",
      limiter: "report",
      handler: async ({ caller, body }) => {
        const input = validate(ReportRequestSchema, body);
        meter(caller, "report", input.runId);
        return brain.report(input);
      },
    },
  };

  /** The brain is for signed-in GQAT accounts: the extension sends its account session token (sne_…). */
  const authenticate = (req: IncomingMessage): Caller => {
    const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? "");
    if (!m) throw new HttpError(401, "sign in required: send 'Authorization: Bearer <account session token>'", { "WWW-Authenticate": "Bearer" });
    const user = deps.portal?.sessionUser(m[1], "extension") ?? null;
    if (!user) throw new HttpError(401, "not signed in, or the session has expired", { "WWW-Authenticate": "Bearer" });
    return { userId: user.id };
  };

  const readJson = async (req: IncomingMessage): Promise<unknown> => {
    const type = (req.headers["content-type"] ?? "").toLowerCase();
    if (!/^application\/json\b/.test(type)) throw new HttpError(415, "Content-Type must be application/json");
    const declared = Number(req.headers["content-length"] ?? NaN);
    if (Number.isFinite(declared) && declared > config.bodyLimitBytes) {
      throw new HttpError(413, `request body too large (limit ${config.bodyLimitBytes} bytes)`);
    }
    const raw = await new Promise<string>((resolve, reject) => {
      const chunks: Buffer[] = [];
      let size = 0;
      const onData = (chunk: Buffer) => {
        size += chunk.length;
        if (size > config.bodyLimitBytes) {
          req.off("data", onData);
          req.off("end", onEnd);
          reject(new HttpError(413, `request body too large (limit ${config.bodyLimitBytes} bytes)`));
          return;
        }
        chunks.push(chunk);
      };
      const onEnd = () => resolve(Buffer.concat(chunks).toString("utf8"));
      req.on("data", onData);
      req.on("end", onEnd);
      req.on("error", reject);
    });
    if (!raw.trim()) throw new HttpError(400, "invalid request: body must be a JSON object");
    try {
      return JSON.parse(raw);
    } catch {
      throw new HttpError(400, "invalid request: body is not valid JSON");
    }
  };

  const portalHandler = deps.portal
    ? portalRoutes({ portal: deps.portal, readJson, isAllowedExtensionOrigin: (o) => isAllowedOrigin(o, config.allowedExtensionIds), publicOrigin: config.portalOrigin, secureCookies: config.secureCookies, notifier: deps.notifier, mailer: deps.mailer })
    : null;

  const handle = async (req: IncomingMessage, res: ServerResponse, state: { userId?: string }) => {
    if (portalHandler) {
      const status = await portalHandler(req, res);
      if (status !== null) return status;
    }
    const origin = req.headers.origin;
    if (origin !== undefined) {
      if (!isAllowedOrigin(origin, config.allowedExtensionIds)) throw new HttpError(403, "origin not allowed");
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Expose-Headers", "Retry-After");
    }
    const path = new URL(req.url ?? "/", "http://localhost").pathname;
    if (req.method === "OPTIONS") {
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
      res.setHeader("Access-Control-Max-Age", "600");
      res.writeHead(204).end();
      return 204;
    }
    // The bare address is what people type: send them to the portal.
    if (path === "/" && portalHandler && (req.method === "GET" || req.method === "HEAD")) {
      res.writeHead(302, { Location: "/portal/" }).end();
      return 302;
    }
    if (path === "/health") {
      if (req.method !== "GET") throw new HttpError(405, "method not allowed", { Allow: "GET" });
      return send(res, 200, { ok: true, version: VERSION, brain: brain.name });
    }
    const route = routes[path];
    if (!route) throw new HttpError(404, "not found");
    if (req.method !== route.method) throw new HttpError(405, "method not allowed", { Allow: route.method });
    const caller = authenticate(req);
    state.userId = caller.userId;
    const rl = limiters[route.limiter].take(caller.userId);
    if (!rl.ok) {
      throw new HttpError(429, "rate limit exceeded, slow down", { "Retry-After": String(Math.max(1, Math.ceil(rl.retryAfterMs / 1000))) });
    }
    const body = route.method === "POST" ? await readJson(req) : undefined;
    const result = await route.handler({ req, caller, body });
    return send(res, 200, result);
  };

  return createHttpServer((req, res) => {
    const started = Date.now();
    const state: { userId?: string } = {};
    const path = (req.url ?? "/").split("?")[0];
    handle(req, res, state)
      .catch((err: unknown) => {
        if (err instanceof HttpError) {
          for (const [k, v] of Object.entries(err.headers)) res.setHeader(k, v);
          return send(res, err.status, { error: err.message });
        }
        log({ event: "unhandled_error", path, error: err instanceof Error ? err.name : "Error" });
        return send(res, 500, { error: "internal error" });
      })
      .then((status) => {
        if (path !== "/health") {
          log({ event: "request", method: req.method, path, status, ms: Date.now() - started, user: state.userId });
        }
        // Discard the rest of an unread or oversized upload so the client can read the response,
        // but cut the connection if it keeps sending far beyond the limit.
        if (!req.complete) {
          let discarded = 0;
          req.on("data", (chunk: Buffer) => {
            discarded += chunk.length;
            if (discarded > 8 * config.bodyLimitBytes) req.socket.destroy();
          });
          req.resume();
        }
      });
  });
}

function send(res: ServerResponse, status: number, body: unknown): number {
  if (res.headersSent) return status;
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(payload);
  return status;
}
