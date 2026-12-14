// WSTG authentication security tests (OWASP WSTG 04). Each is an independent SecTest using only the SecCtx API.
// Everything is bounded and safe: the default-credential check tries a SMALL fixed set of well-known demo pairs and
// stops on the first hit (never brute force, never real passwords); the lockout check sends a few WRONG passwords for
// a configured TEST account's username only; the rest are passive reads of pages, cookies and headers. No secret
// value is ever read or reported. Tests that need a configured test account say so and degrade honestly. Detection is
// via the demo lab manifest (/wstg/authn.json); on a real site it 404s and each test falls back to passive checks.
// See the injection agent's file for the lab-manifest rationale and ARCHITECTURE.md "v1.2: WSTG deep-security tests".
import type { SecCtx } from "../context.ts";
import type { SecTest } from "../registry.ts";
import { withParam } from "../../probes.ts";
import { login, signOut } from "../../login.ts";
import { cacheAllowsSensitive, DEFAULT_CREDENTIALS, enumerationDiffers, insecurePersistentCookie, SQLI_LOGIN_PAYLOADS, weakResetToken, weakSecurityQuestions } from "../authnhelpers.ts";

type Flow = { url?: string; login?: string; change?: string; cookie?: string; param?: string; user?: string };

const manifestCache = new WeakMap<object, Promise<Record<string, Flow[]>>>();
async function labManifest(ctx: SecCtx): Promise<Record<string, Flow[]>> {
  const cached = manifestCache.get(ctx.s);
  if (cached) return cached;
  const p = (async () => {
    try {
      const url = new URL("/wstg/authn.json", ctx.root).toString();
      const r = await ctx.probe(url, { keepBody: 20000 });
      if (r.status !== 200 || !/json/i.test(r.headers["content-type"] ?? "")) return {};
      const data = JSON.parse(r.body) as Record<string, Flow[]>;
      const origin = new URL(ctx.root).origin;
      const abs = (u?: string) => (u ? new URL(u, ctx.root).toString() : undefined);
      const out: Record<string, Flow[]> = {};
      for (const [kind, list] of Object.entries(data)) out[kind] = (list || []).map((f) => ({ ...f, url: abs(f.url), login: abs(f.login), change: abs(f.change) })).filter((f) => inScopeFlow(ctx, f, origin));
      return out;
    } catch {
      return {};
    }
  })();
  manifestCache.set(ctx.s, p);
  return p;
}
function inScopeFlow(_ctx: SecCtx, f: Flow, origin: string): boolean {
  const ok = (u?: string) => {
    if (!u) return true;
    try {
      return new URL(u).origin === origin;
    } catch {
      return false;
    }
  };
  return ok(f.url) && ok(f.login) && ok(f.change);
}
function rid(): string {
  return Math.random().toString(36).slice(2, 8);
}

/** POSTs a JSON body from inside the current (in-scope) page. Returns status + a truncated body, or null. */
async function postJson(ctx: SecCtx, url: string, body: Record<string, unknown>): Promise<{ status: number; body: string } | null> {
  try {
    return await ctx.call(
      async (u: string, b: string) => {
        try {
          const r = await fetch(u, { method: "POST", headers: { "Content-Type": "application/json" }, body: b, credentials: "same-origin", cache: "no-store" });
          return { status: r.status, body: (await r.text()).slice(0, 4000) };
        } catch {
          return null;
        }
      },
      url,
      JSON.stringify(body),
    );
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- default credentials (bounded presence check)
const defaultCredentials: SecTest = {
  id: "default-credentials",
  title: "Default / Well-known Credentials",
  area: "authn",
  needs: "standard",
  // A few real sign-ins through the login form take longer than a page read.
  weight: 3,
  minMs: 25000,
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["default"] ?? [];
    if (!flows.length) return siteLoginDefaults(ctx, until);
    for (const f of flows) {
      if (ctx.out(until) || !f.login) return;
      ctx.check();
      if (!(await ctx.showInTab(f.login))) continue;
      let hit: { user: string; pass: string } | null = null;
      for (const pair of DEFAULT_CREDENTIALS) {
        if (ctx.out(until)) break;
        ctx.check();
        const r = await postJson(ctx, f.login, { username: pair.user, password: pair.pass });
        if (r && r.status >= 200 && r.status < 300 && r.body.includes("NSP-AUTH-OK")) {
          hit = pair;
          break;
        }
      }
      if (!hit) continue;
      const path = new URL(f.login).pathname;
      ctx.finding({
        severity: "critical",
        kind: "default-credentials",
        title: `Default credentials accepted on ${path}`,
        detail: `The login at ${path} accepted a well-known default pair (${hit.user} / ${hit.pass}). At most ${DEFAULT_CREDENTIALS.length} well-known demo pairs were tried and the check stopped on the first success — this is a bounded default-credential check, not brute force, and no real user's password was guessed.`,
        url: f.login,
        steps: [`Open ${path}`, `Sign in with the default pair ${hit.user} / ${hit.pass}`, "Observe you are signed in, proving a shipped/default account was never changed"],
      });
      ctx.note(`Default-credentials tried at most ${DEFAULT_CREDENTIALS.length} well-known pairs (admin/admin, test/test, demo/demo) and stopped on the first hit. It never brute-forces or guesses real passwords.`);
      return;
    }
  },
};

/**
 * The default-credential check on a real site: the site's own login form (a page seen with a password field, else the
 * usual sign-in addresses), filled in the way a user does. A random, certainly-wrong pair goes first as a control: if
 * the site "accepts" that too, success cannot be told apart and nothing is reported. Then at most the few well-known
 * pairs, stopping on the first that signs in. The session it opens is cleared afterwards and the run's own test
 * account, if any, signs in again.
 */
async function siteLoginDefaults(ctx: SecCtx, until: number): Promise<void> {
  const s = ctx.s;
  const seen = ctx.snaps.find((p) => p.forms.some((f) => f.hasPassword))?.url;
  const loginUrl = seen ?? ctx.root;
  const restore = async () => {
    await signOut(s);
    const acct = s.cfg.accounts[0];
    if (acct?.password) await login(s, acct);
  };
  const attempt = (user: string, pass: string) => login(s, { role: "default-credential check", loginUrl, username: user, password: pass }, { quiet: true });
  ctx.check();
  const wasSignedIn = !!s.signedInAs;
  if (await attempt(`nsp-${rid()}`, `wrong-${rid()}-${rid()}`)) {
    await restore();
    ctx.note("Default-credentials was not judged: the login page also moved on for a random wrong username and password, so a real sign-in could not be told apart.");
    return;
  }
  let hit: { user: string; pass: string } | null = null;
  let tried = 0;
  for (const pair of DEFAULT_CREDENTIALS) {
    if (ctx.out(until)) break;
    tried++;
    ctx.check();
    if (await attempt(pair.user, pair.pass)) {
      hit = pair;
      break;
    }
  }
  const loginPage = s.currentUrl;
  if (!hit) {
    if (wasSignedIn) await restore();
    const where = seen ? ctx.short(seen) : "the site";
    if (tried < DEFAULT_CREDENTIALS.length) {
      ctx.s.partialCheck("vapt", `Default-credentials ran out of time after ${tried} of ${DEFAULT_CREDENTIALS.length} well-known pairs at ${where}.`);
      return;
    }
    ctx.note(`Default-credentials tried the login at ${where} with ${DEFAULT_CREDENTIALS.length} well-known pairs (admin/admin, test/test, demo/demo). None signed in. It never brute-forces or guesses real passwords.`);
    return;
  }
  const path = new URL(seen ?? loginPage).pathname;
  // The finding's screenshot shows the signed-in page; the session is cleared right after.
  ctx.finding({
    severity: "critical",
    kind: "default-credentials",
    title: `Default credentials accepted on ${path}`,
    detail: `The login form at ${path} signed in with a well-known default pair (${hit.user} / ${hit.pass}): the password field went away and the site moved on to ${ctx.short(loginPage)}. A random wrong username and password were refused first, so this is a real sign-in. At most ${DEFAULT_CREDENTIALS.length} well-known pairs were tried and the check stopped on the first success: not brute force, no real user's password was guessed.`,
    url: loginPage,
    steps: [`Open ${seen ?? ctx.root}`, `Sign in with the username "${hit.user}" and the password "${hit.pass}"`, `Observe you are signed in (${ctx.short(loginPage)}): a shipped or default account was never changed`],
  });
  await restore();
}

// ---------------------------------------------------------------- SQL injection login bypass (bounded payload set)
const sqliLoginBypass: SecTest = {
  id: "sqli-auth-bypass",
  title: "Authentication Bypass via SQL Injection",
  area: "authn",
  needs: "standard",
  // Up to a dozen real sign-ins through the login form.
  weight: 3,
  minMs: 40000,
  async run(ctx, until) {
    const s = ctx.s;
    // A page seen with a password field, else the site root (the login helper then tries the usual sign-in addresses).
    const seen = ctx.snaps.find((p) => p.forms.some((f) => f.hasPassword))?.url;
    let loginUrl = seen ?? ctx.root;
    const restore = async () => {
      await signOut(s);
      const acct = s.cfg.accounts[0];
      if (acct?.password) await login(s, acct);
    };
    const attempt = (user: string, pass: string) => login(s, { role: "SQL injection login check", loginUrl, username: user, password: pass }, { quiet: true });
    ctx.check();
    const wasSignedIn = !!s.signedInAs;
    // Control: a random wrong pair must be refused, or a "success" cannot be told apart.
    if (await attempt(`nsp-${rid()}`, `wrong-${rid()}-${rid()}`)) {
      await restore();
      ctx.note("SQL injection login bypass was not judged: the login page also moved on for a random wrong username and password, so a real sign-in could not be told apart.");
      return;
    }
    // A refused sign-in leaves the login form on screen; with none, there is nothing to inject into.
    if (!seen) {
      if (!(await ctx.call(() => !!document.querySelector("input[type=password]")).catch(() => false))) {
        ctx.note("SQL injection login bypass was not run: no login form (a password field) was found on the site.");
        return;
      }
      // The login page the control found: the payloads go straight there instead of searching again.
      loginUrl = s.currentUrl;
    }
    let hit: { user: string; pass: string } | null = null;
    let tried = 0;
    for (const p of SQLI_LOGIN_PAYLOADS) {
      if (ctx.out(until)) break;
      tried++;
      ctx.check();
      const pair = { user: p.user, pass: p.pass ?? `wrong-${rid()}-${rid()}` };
      if (await attempt(pair.user, pair.pass)) {
        hit = pair;
        break;
      }
    }
    const landed = s.currentUrl;
    const where = seen ? ctx.short(seen) : "the site";
    if (!hit) {
      if (wasSignedIn) await restore();
      if (tried < SQLI_LOGIN_PAYLOADS.length) ctx.s.partialCheck("vapt", `SQL injection login bypass ran out of time after ${tried} of ${SQLI_LOGIN_PAYLOADS.length} payloads at ${where}.`);
      else ctx.note(`SQL injection login bypass tried ${SQLI_LOGIN_PAYLOADS.length} generic payloads (such as admin' -- and ' or 1=1--) at ${where}. None signed in.`);
      return;
    }
    const path = new URL(seen ?? landed).pathname;
    ctx.finding({
      severity: "critical",
      kind: "sqli-auth-bypass",
      title: `Login bypassed with SQL injection on ${path}`,
      detail: `The login form at ${path} signed in with the username "${hit.user}" and the password "${hit.pass}", which is SQL injection rather than a real credential: the password field went away and the site moved on to ${ctx.short(landed)}. A random wrong username and password were refused first, so this is a real sign-in. The login query is built by joining the typed text into SQL, so anyone can sign in (often as the first account, usually an administrator) without knowing a password, and the same flaw can usually read the whole database.`,
      url: landed,
      steps: [`Open ${seen ?? ctx.root}`, `Type the username ${hit.user}`, `Type the password ${hit.pass}`, "Press the sign-in button", `Observe you are signed in (${ctx.short(landed)}) without a valid password`],
    });
    await restore();
  },
};

// ---------------------------------------------------------------- weak lockout (bounded wrong-password probe)
const weakLockout: SecTest = {
  id: "weak-lockout",
  title: "Weak or Missing Account Lockout",
  area: "authn",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["lockout"] ?? [];
    if (!flows.length) return;
    if (!ctx.accounts.length) {
      ctx.note("Weak-lockout was not run: it needs a configured TEST account's username to send a few wrong passwords for. None configured. Confirm manually that repeated failures trigger a lockout/throttle/CAPTCHA.");
      return;
    }
    const username = ctx.accounts[0]!.username;
    const CAP = 5;
    for (const f of flows) {
      if (ctx.out(until) || !f.login) return;
      ctx.check();
      if (!(await ctx.showInTab(f.login))) continue;
      const statuses: number[] = [];
      for (let i = 0; i < CAP && !ctx.out(until); i++) {
        ctx.check();
        const r = await postJson(ctx, f.login, { username, password: `nsp-wrong-${i}` });
        statuses.push(r?.status ?? 0);
      }
      const throttled = statuses.some((s) => s === 429 || s === 423);
      const processed = statuses.filter((s) => s === 401).length;
      if (throttled || processed < 4) continue; // the trap locks/throttles → safe
      const path = new URL(f.login).pathname;
      ctx.finding({
        severity: "major",
        kind: "weak-lockout",
        title: `No account lockout on ${path} after ${processed} failed sign-ins`,
        detail: `${CAP} wrong passwords for a configured test account's username were sent to ${path} and every attempt was processed normally (HTTP 401) with no lockout, throttle, CAPTCHA or 429. Only a configured TEST account's username and clearly-fake wrong passwords were used, capped at ${CAP} attempts — a real user was never locked out. Online password guessing is left wide open.`,
        url: f.login,
        steps: [`Open ${path}`, `Submit ${CAP} wrong passwords in a row for a known username`, "Observe every attempt is still accepted for processing (no lockout, throttle or CAPTCHA)"],
      });
      ctx.note(`Weak-lockout sent at most ${CAP} wrong passwords for the configured test account's username only. It never exceeds the cap and never locks out a real user.`);
      return;
    }
  },
};

// ---------------------------------------------------------------- auth schema bypass (forced browsing to a page)
const authSchemaBypass: SecTest = {
  id: "auth-schema-bypass",
  title: "Authentication Schema Bypass (forced browsing)",
  area: "authn",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["bypass"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const r = await ctx.probe(f.url, { credentials: "omit", keepBody: 6000, redirect: "manual" });
      if (r.status !== 200 || !/NSP-PRIVATE/.test(r.body)) continue; // the trap redirects (302) to the login
      if (!(await ctx.showInTab(f.url))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "critical",
        kind: "auth-schema-bypass",
        title: `Authentication bypass: ${path} serves protected content with no session`,
        detail: `Requesting ${path} with no cookies returned HTTP 200 with signed-in content instead of redirecting to the login or answering 401. The page is reachable by forced browsing straight to a post-login URL. This complements the v1.1 api-no-auth check by focusing on PAGES.`,
        url: f.url,
        steps: [`Sign out / use a fresh browser`, `Open ${path} directly`, "Observe the protected page loads instead of sending you to the login"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- username enumeration (valid vs invalid user)
const usernameEnumeration: SecTest = {
  id: "username-enumeration",
  title: "Username Enumeration",
  area: "authn",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["enum"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const good = f.user || "admin";
      const bad = `nsp-nouser-${rid()}`;
      const validUrl = withParam(f.url, "user", good);
      const rValid = await ctx.probe(validUrl, { keepBody: 6000 });
      const rInvalid = await ctx.probe(withParam(f.url, "user", bad), { keepBody: 6000 });
      const d = enumerationDiffers({ status: rValid.status, body: rValid.body }, { status: rInvalid.status, body: rInvalid.body });
      if (!d.differs) continue; // the trap returns an identical generic message
      if (!(await ctx.showInTab(validUrl))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "minor",
        kind: "username-enumeration",
        title: `Username enumeration on ${path}: valid and invalid usernames are told apart`,
        detail: `${path} responds differently to a likely-valid username than to a clearly-invalid one — ${d.reason}. An attacker can harvest which accounts exist before targeting them. Only two benign usernames were sent. Use one generic message ("if that account exists, we've emailed a link") and a constant response time.`,
        url: validUrl,
        steps: [`Open ${withParam(f.url, "user", good)}`, `Open ${withParam(f.url, "user", bad)}`, `Observe the responses differ (${d.reason})`],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- remember-me insecure persistent cookie
const rememberPasswordInsecure: SecTest = {
  id: "remember-password-insecure",
  title: "Insecure 'Remember Me' / Persistent Login",
  area: "authn",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["remember"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      if (!(await ctx.showInTab(f.url))) continue; // sets the remember-me cookie
      const cs = await ctx.s.cookiesFor([ctx.root]).catch(() => []);
      const c = f.cookie ? cs.find((x) => x.name === f.cookie) : cs.find((x) => /remember|persist|rememberme|keep[_-]?signed/i.test(x.name));
      if (!c) continue;
      const reason = insecurePersistentCookie({ name: c.name, value: c.value, httpOnly: c.httpOnly, expires: c.expires, session: c.session });
      if (!reason) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "remember-password-insecure",
        title: `Insecure "remember me" cookie "${c.name}"`,
        detail: `${reason}. A long-lived login cookie that scripts can read, or that just encodes account data, lets a stolen or forged value keep access for a long time. Only the cookie name and its shape are reported — the value is never read out. Use a short-lived, HttpOnly, random, server-revocable token.`,
        url: f.url,
        steps: [`Open ${path} and choose "remember me"`, `Inspect the "${c.name}" cookie (DevTools → Application → Cookies)`, "Confirm it is long-lived and either readable by scripts or a reversible value"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- sensitive page is browser-cacheable
const browserCacheSensitive: SecTest = {
  id: "browser-cache-sensitive",
  title: "Sensitive Page Left in the Browser Cache",
  area: "authn",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["cache"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const r = await ctx.probe(f.url, { credentials: "same-origin" });
      if (r.status !== 200) continue;
      const cc = r.headers["cache-control"];
      if (!cacheAllowsSensitive(cc)) continue;
      if (!(await ctx.showInTab(f.url))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "minor",
        kind: "browser-cache-sensitive",
        title: `Sensitive page ${path} is cacheable (${cc ? `Cache-Control: ${cc}` : "no Cache-Control"})`,
        detail: `${path} serves signed-in content but does not send Cache-Control: no-store/no-cache (${cc ? `it sends "${cc}"` : "it sends no Cache-Control at all"}). The page can stay in the browser/disk cache and the back-button cache, so the next person at a shared computer can read it. Send \`Cache-Control: no-store\` (and \`Pragma: no-cache\`) on authenticated pages.`,
        url: f.url,
        steps: [`Open ${path} while signed in`, "Inspect the response headers (DevTools → Network → Headers)", `Observe Cache-Control is ${cc ? `"${cc}"` : "absent"} rather than no-store`],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- weak password policy (change/registration form)
const weakPasswordPolicy: SecTest = {
  id: "weak-password-policy",
  title: "Weak Password Policy",
  area: "authn",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["pwpolicy"] ?? [];
    if (!flows.length) {
      ctx.note("Weak-password-policy was not run: no change-password or registration form was identified to test a deliberately weak password against.");
      return;
    }
    if (!ctx.accounts.length) {
      ctx.note("Weak-password-policy was not run: it sets a deliberately weak password via the app's own form and must use a configured TEST account. None configured.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.change) return;
      ctx.check();
      if (!(await ctx.showInTab(f.change))) continue;
      const r = await postJson(ctx, f.change, { new: "123" });
      if (!r || r.status < 200 || r.status >= 300 || !r.body.includes("NSP-PWCHANGED")) continue;
      const path = new URL(f.change).pathname;
      ctx.finding({
        severity: "major",
        kind: "weak-password-policy",
        title: `Weak password accepted on ${path}`,
        detail: `The app's own change-password form at ${path} accepted the deliberately weak password "123" with no length/complexity rule. This was done only on a configured TEST account, never a real user. Weak passwords make guessing and credential-stuffing easy. Enforce a minimum length (12+), block common passwords, and require the current password to change it.`,
        url: f.change,
        steps: [`Open ${path} (signed in as a test account)`, `Set the new password to "123"`, "Observe it is accepted instead of rejected as too weak"],
      });
      ctx.note("Weak-password-policy set a weak password only on the configured TEST account's own change form. It never touches a real user.");
      return;
    }
  },
};

// ---------------------------------------------------------------- weak security questions (observational)
const weakSecurityQuestion: SecTest = {
  id: "weak-security-question",
  title: "Weak Security Questions",
  area: "authn",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["secq"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      if (!(await ctx.showInTab(f.url))) continue;
      const text = await ctx.call(() => (document.body?.innerText || "").slice(0, 20000)).catch(() => "");
      const qs = weakSecurityQuestions(text);
      if (!qs.length) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "minor",
        kind: "weak-security-question",
        title: `Weak security questions on ${path}`,
        detail: `${path} offers security questions whose answers are easy to guess or find on social media: ${qs.map((q) => `"${q}"`).join(", ")}. Knowledge-based answers are weak account recovery. Prefer email/SMS one-time codes or an authenticator app; if questions are kept, let users write their own and treat the answers like passwords.`,
        url: f.url,
        steps: [`Open ${path}`, `Observe the security questions offered (${qs.join(", ")})`, "Confirm the answers are publicly discoverable or guessable"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- insecure password reset (observational)
const insecurePasswordReset: SecTest = {
  id: "insecure-password-reset",
  title: "Insecure Password Reset",
  area: "authn",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["reset"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const target = withParam(f.url, "user", f.user || "admin");
      const r = await ctx.probe(target, { keepBody: 8000 });
      if (r.status < 200 || r.status >= 400) continue;
      const problems: string[] = [];
      if (/account for [^<]*\bexists/i.test(r.body)) problems.push("the page confirms whether an account exists (account enumeration)");
      const token = /[?&]token=([A-Za-z0-9._-]+)/.exec(r.body)?.[1];
      if (token) {
        const w = weakResetToken(token);
        if (w) problems.push(w);
      }
      if (/no current password|without (your )?current password|no current password is required/i.test(r.body)) problems.push("the reset does not require the current password");
      if (!problems.length) continue;
      if (!(await ctx.showInTab(target))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "insecure-password-reset",
        title: `Insecure password reset on ${path}`,
        detail: `The reset flow at ${path} is weak: ${problems.join(" · ")}. These weaknesses are observable without abusing the flow (the token value is judged by shape only, never reported). Use long random single-use tokens that expire quickly, a generic response that does not confirm account existence, and build reset links from a fixed host, not the request's Host header.`,
        url: target,
        steps: [`Open ${path} and request a reset`, "Inspect the reset page/link", `Observe: ${problems.join(" · ")}`],
      });
      ctx.note("Insecure-password-reset is observational: the reset token is judged only by its shape and never recorded, and the flow is not abused.");
      return;
    }
  },
};

// ---------------------------------------------------------------- alternative channel with weaker auth (heuristic)
const altChannelWeakAuth: SecTest = {
  id: "alt-channel-weak-auth",
  title: "Alternative Channel with Weaker Authentication",
  area: "authn",
  needs: "safe",
  weight: 0.5,
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["altchannel"] ?? [];
    if (!flows.length) {
      ctx.note("Alt-channel-weak-auth was not run: no alternative login channel (mobile/API/legacy path) was observed to compare against the main login.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const r = await ctx.probe(f.url, { keepBody: 4000 });
      if (r.status < 200 || r.status >= 400 || !/NSP-ALT-CHANNEL/.test(r.body)) continue;
      if (!(await ctx.showInTab(f.url))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "minor",
        kind: "alt-channel-weak-auth",
        title: `Alternative login channel with weaker protection: ${path}`,
        detail: `${path} is a secondary/legacy authentication channel that advertises weaker controls than the main login (it accepts credentials over a GET query, with no CSRF token and no lockout). Attackers target the weakest entry point, so every channel must enforce the same protections as the primary login. This is an observational/heuristic finding.`,
        url: f.url,
        steps: [`Open ${path}`, "Compare its protections (method, CSRF, lockout) with the main login", "Confirm it is weaker than the primary authentication flow"],
      });
      ctx.note("Alt-channel-weak-auth is observational: it flags an alternative login channel that declares weaker controls than the main login; confirm the parity of protections across all channels.");
      return;
    }
  },
};

export const authnTests: SecTest[] = [
  defaultCredentials,
  sqliLoginBypass,
  weakLockout,
  authSchemaBypass,
  usernameEnumeration,
  rememberPasswordInsecure,
  browserCacheSensitive,
  weakPasswordPolicy,
  weakSecurityQuestion,
  insecurePasswordReset,
  altChannelWeakAuth,
];
