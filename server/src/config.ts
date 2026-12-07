// Runtime configuration, read from environment variables (see README.md).
import type { MailAuth, MailConfig, MailSecurity } from "./mailer.ts";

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
  /**
   * Outgoing email (welcome, sign-in alerts, operator notices) as the environment configures it: an SMTP server and
   * a From address (SMTP_USER or MAIL_FROM); unset: off. A platform admin can configure all of it in the portal
   * instead (Settings -> Email); what is saved there wins, and this is the fallback.
   */
  mail: MailConfig | undefined;
  /** Where sign-up and sign-in notices for the operator go (NOTIFY_EMAIL); defaults to the From address. */
  notifyEmail: string | undefined;
  /** Key for the SMTP password at rest (SETTINGS_KEY, 32 bytes as hex or base64); unset: a key kept in the database. */
  settingsKey: string | undefined;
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
    mail: mailFrom(env),
    notifyEmail: nonEmpty(env.NOTIFY_EMAIL) ?? nonEmpty(env.MAIL_FROM) ?? nonEmpty(env.SMTP_USER),
    settingsKey: nonEmpty(env.SETTINGS_KEY),
  };
}

const SECURITIES: MailSecurity[] = ["tls", "starttls", "none"];
const AUTHS: MailAuth[] = ["auto", "login", "plain", "none"];
/** The port each security mode listens on by convention. */
const PORT_FOR: Record<MailSecurity, number> = { tls: 465, starttls: 587, none: 25 };

function mailFrom(env: NodeJS.ProcessEnv): MailConfig | undefined {
  const user = nonEmpty(env.SMTP_USER) ?? "";
  // Gmail shows app passwords in groups of four ("abcd efgh ijkl mnop"): the spaces are not part of it.
  const pass = nonEmpty(env.SMTP_PASS)?.replace(/\s+/g, "") ?? "";
  const fromEmail = nonEmpty(env.MAIL_FROM) ?? user;
  const port = intFrom(env.SMTP_PORT, 0);
  const askedSecurity = nonEmpty(env.SMTP_SECURITY)?.toLowerCase() as MailSecurity | undefined;
  const security = askedSecurity && SECURITIES.includes(askedSecurity) ? askedSecurity : port === 587 ? "starttls" : port === 25 ? "none" : "tls";
  const askedAuth = nonEmpty(env.SMTP_AUTH)?.toLowerCase() as MailAuth | undefined;
  const authMethod = askedAuth && AUTHS.includes(askedAuth) ? askedAuth : "auto";
  // Off unless the environment names a sender; with authentication (the default) credentials are needed too.
  if (!fromEmail) return undefined;
  if (authMethod !== "none" && (!user || !pass)) return undefined;
  return {
    host: nonEmpty(env.SMTP_HOST) ?? "smtp.gmail.com",
    port: port || PORT_FOR[security],
    security,
    user,
    pass,
    authMethod,
    fromName: nonEmpty(env.MAIL_FROM_NAME) ?? "SpiderNetra",
    fromEmail,
    replyTo: nonEmpty(env.MAIL_REPLY_TO) ?? "",
    rejectUnauthorized: env.SMTP_TLS_REJECT_UNAUTHORIZED !== "0",
    timeoutMs: intFrom(env.SMTP_TIMEOUT_MS, 20_000),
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
