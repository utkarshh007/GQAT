// The signed-in SpiderNetra account: the extension session (a bearer token kept in the extension's private storage,
// never visible to web pages) and calls to the SpiderNetra server's account API. The server is the authority for the
// plan, the remaining scans and whether a scan may start; the extension only displays what it says.

export type StoredAccount = { token: string; serverUrl: string; email: string; name: string };

export type PlanOffer = { id: string; name: string; description: string; price: number; currency: string; validityDays: number; scanQuota: number; billingInterval: string; isFree: boolean };

export type AccountInfo = {
  user: { id: string; name: string; email: string };
  workspace: { id: string; name: string; role: string; personal: boolean; status: string } | null;
  plan: { id: string; name: string; isFree: boolean; price: number; currency: string; validityDays: number; scanQuota: number; quotaMode: string } | null;
  subscription: { status: string; periodStart: string; periodEnd: string; billing: string } | null;
  scans: { total: number; used: number; remaining: number; running: number; renewsOrExpiresAt: string } | null;
  canScan: boolean;
  blockedBy: string[];
  canPurchase: boolean;
  recentScans: { id: string; target: string; status: string; createdAt: string; pages: number; findings: Record<string, number> }[];
};

export type ApiResult<T> = { ok: true; status: number; data: T } | { ok: false; status: number; code: string; message: string };

export async function getAccount(): Promise<StoredAccount | null> {
  const v = (await chrome.storage.local.get("account")) as { account?: StoredAccount };
  return v.account?.token ? v.account : null;
}

export async function setAccount(a: StoredAccount | null): Promise<void> {
  if (a) await chrome.storage.local.set({ account: a });
  else await chrome.storage.local.remove("account");
}

/** The server origin from a URL the user typed ("https://x.example/anything" → "https://x.example"). */
export function serverOrigin(raw: string): string | null {
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    // Plain http is only acceptable for a server on this machine (development).
    if (u.protocol === "http:" && !/^(localhost|127\.0\.0\.1|\[::1\])$/.test(u.hostname)) return null;
    return u.origin;
  } catch {
    return null;
  }
}

/** One call to the account API. Errors come back as { ok: false, code, message }, never as exceptions. */
export async function accountApi<T>(serverUrl: string, path: string, o: { method?: "GET" | "POST"; body?: unknown; token?: string; timeoutMs?: number } = {}): Promise<ApiResult<T>> {
  try {
    const r = await fetch(`${serverUrl}${path}`, {
      method: o.method ?? (o.body === undefined ? "GET" : "POST"),
      headers: { Accept: "application/json", ...(o.body === undefined ? {} : { "Content-Type": "application/json" }), ...(o.token ? { Authorization: `Bearer ${o.token}` } : {}) },
      body: o.body === undefined ? undefined : JSON.stringify(o.body),
      credentials: "omit",
      signal: AbortSignal.timeout(o.timeoutMs ?? 15_000),
    });
    const data = (await r.json().catch(() => ({}))) as { error?: { code?: string; message?: string } };
    if (!r.ok) return { ok: false, status: r.status, code: data.error?.code ?? "error", message: data.error?.message ?? `the server answered ${r.status}` };
    return { ok: true, status: r.status, data: data as T };
  } catch (e) {
    return { ok: false, status: 0, code: "network", message: `Could not reach the SpiderNetra server (${(e as Error).message}).` };
  }
}

/** Plain-language reasons for a refused scan. */
export const BLOCK_REASONS: Record<string, string> = {
  quota_exhausted: "You have used all the scans in your plan.",
  subscription_inactive: "Your plan has expired.",
  organization_suspended: "This workspace is suspended. Contact support.",
  concurrency_limit: "Another scan is still running for this account.",
  not_permitted: "Your role in this workspace cannot run scans.",
  no_workspace: "Your account has no workspace yet.",
  authorization_required: "Confirm that you own the site or have permission to test it.",
  target_restricted: "Internal and private addresses (localhost, 10.x, 192.168.x, cloud metadata…) cannot be scanned.",
  target_not_authorized: "This site is not authorized for your workspace. Ask a workspace admin to add it in the portal.",
  signed_out: "Sign in to scan.",
};
