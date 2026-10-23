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
