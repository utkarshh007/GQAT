// The panel's account screens: sign in, sign up, forgot password, the plan/scans card, the upgrade view (plans and
// checkout) and sign-out. Everything shown comes from the SpiderNetra server; the extension decides nothing about
// quotas. All text is set with textContent (never HTML).
import { accountApi, BLOCK_REASONS, getAccount, serverOrigin, setAccount, type AccountInfo, type PlanOffer, type StoredAccount } from "../shared/account.ts";
import { DEFAULT_SETTINGS, type ActiveRun, type Settings } from "../shared/types.ts";

const $ = (id: string) => document.getElementById(id)!;
const input = (id: string) => $(id) as HTMLInputElement;

let current: StoredAccount | null = null;
let info: AccountInfo | null = null;
let plans: PlanOffer[] = [];
let onSignedIn: () => void = () => {};

export const signedIn = () => current;
export const accountInfo = () => info;

const money = (minor: number, currency: string) => new Intl.NumberFormat(currency === "INR" ? "en-IN" : undefined, { style: "currency", currency, maximumFractionDigits: minor % 100 ? 2 : 0 }).format(minor / 100);
const day = (s: string) => new Date(s).toLocaleDateString(undefined, { dateStyle: "medium" });

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function setBusy(form: HTMLFormElement, busy: boolean, label?: string): void {
  const b = form.querySelector<HTMLButtonElement>("button[type=submit]")!;
  b.disabled = busy;
  if (label) b.textContent = busy ? "Please wait…" : label;
}

function showError(id: string, msg: string): void {
  const e = $(id);
  e.textContent = msg;
  e.hidden = !msg;
}

// ---------- signed-out screens ----------

function authMode(mode: "login" | "signup" | "forgot"): void {
  $("login-form").hidden = mode !== "login";
  $("signup-form").hidden = mode !== "signup";
  $("forgot-form").hidden = mode !== "forgot";
  $("auth-tab-login").setAttribute("aria-selected", String(mode === "login"));
  $("auth-tab-signup").setAttribute("aria-selected", String(mode === "signup"));
  ($("auth-tabs") as HTMLElement).hidden = mode === "forgot";
  (document.querySelector<HTMLInputElement>(mode === "login" ? "#login-email" : mode === "signup" ? "#signup-name" : "#forgot-email"))?.focus();
}

function chosenServer(): string | null {
  const s = serverOrigin(input("auth-server").value);
  if (!s) showError(document.querySelector("#signup-form:not([hidden])") ? "signup-error" : "login-error", "Enter a valid server address (https://…; http only for this computer).");
  return s;
}

async function finishSignIn(server: string, token: string, a: AccountInfo): Promise<void> {
  current = { token, serverUrl: server, email: a.user.email, name: a.user.name };
  info = a;
  await setAccount(current);
  showApp();
  onSignedIn();
}

function bindAuth(): void {
  $("auth-tab-login").addEventListener("click", () => authMode("login"));
  $("auth-tab-signup").addEventListener("click", () => authMode("signup"));
  $("forgot-link").addEventListener("click", () => authMode("forgot"));
  $("forgot-back").addEventListener("click", () => authMode("login"));
  for (const btn of document.querySelectorAll<HTMLButtonElement>("[data-toggle-pw]")) {
    btn.addEventListener("click", () => {
      const i = input(btn.dataset.togglePw!);
      const show = i.type === "password";
      i.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
      btn.setAttribute("aria-pressed", String(show));
    });
  }
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("login-error", "");
    const email = input("login-email").value.trim();
    const password = input("login-password").value;
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return showError("login-error", "Enter your email address.");
    if (!password) return showError("login-error", "Enter your password.");
    const server = chosenServer();
    if (!server) return;
    const form = $("login-form") as HTMLFormElement;
    setBusy(form, true, "Sign in");
    const r = await accountApi<{ token: string; account: AccountInfo }>(server, "/api/v1/auth/extension/login", { body: { email, password } });
    setBusy(form, false, "Sign in");
    if (!r.ok) return showError("login-error", r.code === "invalid_credentials" ? "Wrong email or password." : r.message);
    input("login-password").value = "";
    await finishSignIn(server, r.data.token, r.data.account);
  });
  $("signup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("signup-error", "");
    const name = input("signup-name").value.trim();
    const email = input("signup-email").value.trim();
    const password = input("signup-password").value;
    const company = input("signup-company").value.trim();
    if (!name) return showError("signup-error", "Enter your name.");
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return showError("signup-error", "Enter a valid email address.");
    if (password.length < 12) return showError("signup-error", "Use at least 12 characters for your password.");
    const server = chosenServer();
    if (!server) return;
    const form = $("signup-form") as HTMLFormElement;
    setBusy(form, true, "Create free account");
    const r = await accountApi<{ token: string; account: AccountInfo }>(server, "/api/v1/auth/register", { body: { name, email, password, company: company || undefined, client: "extension" } });
    setBusy(form, false, "Create free account");
    if (!r.ok) return showError("signup-error", r.code === "email_taken" ? "An account with this email already exists. Sign in instead." : r.message);
    input("signup-password").value = "";
    await finishSignIn(server, r.data.token, r.data.account);
  });
  $("forgot-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = input("forgot-email").value.trim();
    const server = serverOrigin(input("auth-server").value);
    const msg = $("forgot-msg");
    if (!server || !email) {
      msg.textContent = "Enter your email address.";
      return;
    }
    const r = await accountApi<{ message: string }>(server, "/api/v1/auth/password-reset/request", { body: { email } });
    msg.textContent = r.ok ? r.data.message : r.message;
  });
}

// ---------- signed-in views ----------

function showAuth(): void {
  $("auth").hidden = false;
  $("app").hidden = true;
  authMode("login");
}

function showApp(): void {
  $("auth").hidden = true;
  $("app").hidden = false;
  render();
}

function render(): void {
  const a = info;
  const card = $("acct-card");
  card.hidden = !a;
  if (!a) return;
  ($("acct-who") as HTMLElement).textContent = a.user.email;
  $("set-acct-email").textContent = a.user.email;
  $("set-acct-workspace").textContent = a.workspace ? `${a.workspace.name} (${a.workspace.role})` : "none";
  $("set-acct-plan").textContent = a.plan ? a.plan.name : "–";
  if (!a.plan || !a.scans) {
    $("acct-plan").textContent = "No plan";
    $("acct-left").textContent = "";
    $("acct-expiry").textContent = BLOCK_REASONS[a.blockedBy[0] ?? ""] ?? "";
  } else {
    $("acct-plan").textContent = `${a.plan.name} plan`;
    const st = $("acct-status");
    st.textContent = a.subscription?.status === "expired" ? "expired" : a.scans.remaining === 0 ? "no scans left" : "active";
    st.className = `pill ${a.canScan ? "pill-done" : "pill-stopping"}`;
    $("acct-left").textContent = `${a.scans.remaining} of ${a.scans.total} scan${a.scans.total === 1 ? "" : "s"} left`;
    const pct = a.scans.total ? Math.min(100, Math.round((a.scans.used / a.scans.total) * 100)) : 100;
    const m = $("acct-meter");
    m.style.width = `${pct}%`;
    m.parentElement!.className = `meter ${pct >= 100 ? "bad" : pct >= 80 ? "warn" : ""}`;
    $("acct-expiry").textContent = a.plan.isFree ? "Free trial scan. Upgrade for more." : `Valid until ${day(a.scans.renewsOrExpiresAt)}`;
  }
  const start = $("start") as HTMLButtonElement;
  start.disabled = !a.canScan;
  start.title = a.canScan ? "" : (a.blockedBy.map((b) => BLOCK_REASONS[b] ?? b).join(" ") || "Scanning is not available");
  if (!a.canScan && a.blockedBy.some((b) => b === "quota_exhausted" || b === "subscription_inactive")) void showUpgrade(a.blockedBy[0]);
  else if (a.canScan) $("upgrade").hidden = true;
  else {
    $("upgrade").hidden = false;
    const busy = a.blockedBy.includes("concurrency_limit");
    $("upgrade-title").textContent = busy ? "Another scan is still running" : "Scanning is not available";
    $("upgrade-why").textContent = a.blockedBy.map((b) => BLOCK_REASONS[b] ?? b).join(" ");
    $("upgrade-plans").replaceChildren(...(busy ? runningScans(a) : []));
    $("upgrade-note").textContent = busy ? "If that scan is not running any more (the browser closed or the extension was reloaded during it), stop it here to start a new one." : "";
  }
}

/** The account's running scans, each with a button that stops it: in this browser if it runs here, otherwise by
 * telling the server it ended (a scan lost when the browser closed or the extension reloaded). */
function runningScans(a: AccountInfo): HTMLElement[] {
  return a.recentScans
    .filter((s) => s.status === "running")
    .map((s) => {
      const row = el("div", "running-scan");
      row.append(el("p", "", `${s.target} · started ${new Date(s.createdAt).toLocaleString()}`));
      const btn = el("button", "btn btn-ghost btn-danger btn-small", "Stop this scan");
      btn.type = "button";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "Stopping…";
        const local = ((await chrome.runtime.sendMessage({ type: "runs" }).catch(() => [])) as ActiveRun[]).find((r) => r.scanId === s.id);
        if (local) await chrome.runtime.sendMessage({ type: "stop", tabId: local.tabId }).catch(() => {});
        else if (current) await accountApi(current.serverUrl, `/api/v1/account/scans/${s.id}/finish`, { token: current.token, body: { status: "interrupted", error: "stopped from the extension: no longer running in this browser" } });
        await new Promise((r) => setTimeout(r, local ? 2500 : 300));
        await refreshAccount();
      });
      row.append(btn);
      return row;
    });
}

/** Shows why scanning is unavailable and the plans to choose from. */
export async function showUpgrade(reason?: string): Promise<void> {
  const box = $("upgrade");
  box.hidden = false;
  $("upgrade-title").textContent = "Choose a plan to keep scanning";
  $("upgrade-why").textContent = reason ? (BLOCK_REASONS[reason] ?? reason) : "";
  if (!plans.length && current) {
    const r = await accountApi<PlanOffer[]>(current.serverUrl, "/api/v1/plans");
    if (r.ok) plans = r.data;
  }
  const list = $("upgrade-plans");
  list.replaceChildren();
  const canBuy = !!info?.canPurchase;
  for (const p of plans.filter((x) => !x.isFree)) {
    const item = el("div", "plan");
    const head = el("div", "plan-head");
    head.append(el("b", "", p.name), el("span", "plan-price", money(p.price, p.currency)));
    const btn = el("button", "btn btn-primary btn-small", info?.plan?.id === p.id ? "Renew" : "Buy");
    btn.type = "button";
    btn.disabled = !canBuy;
    btn.addEventListener("click", () => void buy(p, btn));
    item.append(head, el("small", "", `${p.scanQuota.toLocaleString()} URL scans · ${p.validityDays} days`), btn);
    list.append(item);
  }
  $("upgrade-note").textContent = !plans.length ? "Plans could not be loaded." : canBuy ? "Checkout opens in a new tab. After paying, come back and press Refresh." : info?.workspace && !info.workspace.personal ? "Only the workspace owner or an admin can buy a plan." : "Online payment is not available on this server yet. Contact SpiderNetra support.";
}

async function buy(p: PlanOffer, btn: HTMLButtonElement): Promise<void> {
  if (!current) return;
  btn.disabled = true;
  const r = await accountApi<{ checkoutPath: string }>(current.serverUrl, "/api/v1/account/checkout", { token: current.token, body: { planId: p.id, orgId: info?.workspace?.id } });
  btn.disabled = false;
  if (!r.ok) {
    $("upgrade-note").textContent = r.message;
    return;
  }
  await chrome.tabs.create({ url: `${current.serverUrl}${r.data.checkoutPath}` });
}

/** Reloads the account from the server (plan, scans left, whether a scan may start). */
export async function refreshAccount(): Promise<void> {
  if (!current) return;
  const r = await accountApi<AccountInfo>(current.serverUrl, `/api/v1/account${info?.workspace ? `?orgId=${encodeURIComponent(info.workspace.id)}` : ""}`, { token: current.token });
  if (!r.ok && r.status === 401) return signOut(false);
  if (r.ok) info = r.data;
  render();
}

export async function signOut(callServer = true): Promise<void> {
  if (current && callServer) await accountApi(current.serverUrl, "/api/v1/auth/extension/logout", { token: current.token, body: {} });
  current = null;
  info = null;
  await setAccount(null);
  showAuth();
}

export function openPortal(): void {
  if (current) void chrome.tabs.create({ url: `${current.serverUrl}/portal` });
}

/** Shows the right screen for the stored account; calls `whenSignedIn` once the user is signed in. */
export async function initAccount(settings: Settings, whenSignedIn: () => void): Promise<void> {
  onSignedIn = whenSignedIn;
  bindAuth();
  $("acct-refresh").addEventListener("click", () => void refreshAccount());
  $("acct-upgrade").addEventListener("click", () => void showUpgrade());
  $("acct-portal").addEventListener("click", openPortal);
  $("open-portal").addEventListener("click", openPortal);
  $("sign-out").addEventListener("click", () => void signOut());
  document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && void refreshAccount());
  input("auth-server").value = settings.serviceUrl || DEFAULT_SETTINGS.serviceUrl;
  current = await getAccount();
  if (!current) return showAuth();
  showApp();
  await refreshAccount();
  if (current) whenSignedIn();
}
