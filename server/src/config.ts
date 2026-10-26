// Runtime configuration, read from environment variables (see README.md).

export type Config = {
  port: number;
  host: string;
  anthropicApiKey: string | undefined;
  model: string;
  decideModel: string;
  databasePath: string;
  /** Chrome extension ids allowed by CORS. Empty means any chrome-extension:// origin. */
  allowedExtensionIds: string[];
  bodyLimitBytes: number;
  modelTimeoutMs: number;
  anthropicBaseUrl: string;
  /** The operations portal's public origin (PORTAL_ORIGIN), used for the CSRF origin check; unset: the Host header. */
  portalOrigin: string | undefined;
  /** Session cookies get the Secure flag: true when PORTAL_ORIGIN is https, or COOKIE_SECURE=1. */
  secureCookies: boolean;
  /** Payments: PAYMENT_PROVIDER=razorpay (with RAZORPAY_* keys) or dev (development only); unset: purchases are off. */
  paymentProvider: string | undefined;
  razorpayKeyId: string | undefined;
  razorpayKeySecret: string | undefined;
  razorpayWebhookSecret: string | undefined;
  /** ALLOW_PRIVATE_TARGETS=1 lets self-serve users scan localhost/private addresses (local development only). */
  allowPrivateTargets: boolean;
  production: boolean;
};

export const DEFAULT_MODEL = "claude-opus-5-5";

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const model = nonEmpty(env.NETRAS_MODEL) ?? DEFAULT_MODEL;
  return {
    port: intFrom(env.PORT, 8787),
    host: nonEmpty(env.HOST) ?? "127.0.0.1",
    anthropicApiKey: nonEmpty(env.ANTHROPIC_API_KEY),
    model,
    decideModel: nonEmpty(env.NETRAS_DECIDE_MODEL) ?? model,
    databasePath: nonEmpty(env.DATABASE_PATH) ?? "data/netras.db",
    allowedExtensionIds: (env.ALLOWED_EXTENSION_IDS ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    bodyLimitBytes: intFrom(env.BODY_LIMIT_BYTES, 2 * 1024 * 1024),
    modelTimeoutMs: intFrom(env.NETRAS_MODEL_TIMEOUT_MS, 25_000),
    anthropicBaseUrl: nonEmpty(env.ANTHROPIC_BASE_URL) ?? "https://api.anthropic.com",
    portalOrigin: nonEmpty(env.PORTAL_ORIGIN)?.replace(/\/+$/, ""),
    paymentProvider: nonEmpty(env.PAYMENT_PROVIDER),
    razorpayKeyId: nonEmpty(env.RAZORPAY_KEY_ID),
    razorpayKeySecret: nonEmpty(env.RAZORPAY_KEY_SECRET),
    razorpayWebhookSecret: nonEmpty(env.RAZORPAY_WEBHOOK_SECRET),
    allowPrivateTargets: env.ALLOW_PRIVATE_TARGETS === "1",
    production: env.NODE_ENV === "production",
    secureCookies: env.COOKIE_SECURE === "1" || /^https:/i.test(env.PORTAL_ORIGIN ?? ""),
  };
}

function nonEmpty(v: string | undefined): string | undefined {
  const t = v?.trim();
  return t ? t : undefined;
}

function intFrom(v: string | undefined, fallback: number): number {
  const n = Number.parseInt(v ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
