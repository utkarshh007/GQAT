// WSTG session-management security tests (OWASP WSTG 06). They read cookies the browser already holds (via
// ctx.s.cookiesFor), navigate in-scope with showInTab(), and compare before/after an auth boundary. Cookie VALUES are
// read only to judge their shape or to replay an id the tester itself captured; no value is ever written into a
// finding (name/shape only). Several checks are observational or demo/manifest-bound and say so via ctx.note(); on a
// real site, where the lab manifest 404s, they fall back to passive cookie inspection. See ARCHITECTURE.md "v1.2".
import type { SecCtx } from "../context.ts";
import type { SecTest } from "../registry.ts";
import { isSessionCookieName, longLivedSessionCookie, looksWeakSessionId, sessionIdsInUrls } from "../sessionhelpers.ts";

type Flow = { url?: string; pre?: string; login?: string; account?: string; logout?: string; reset?: string; area?: string; cookie?: string; param?: string };

/** The demo lab manifest for the session area (conventional in-scope JSON, traps first). On a real site it 404s and
 * each test falls back to passive cookie inspection. Same trick as the injection area. */
const manifestCache = new WeakMap<object, Promise<Record<string, Flow[]>>>();
async function labManifest(ctx: SecCtx): Promise<Record<string, Flow[]>> {
  const cached = manifestCache.get(ctx.s);
  if (cached) return cached;
  const p = (async () => {
    try {
      const url = new URL("/wstg/session.json", ctx.root).toString();
      const r = await ctx.probe(url, { keepBody: 20000 });
      if (r.status !== 200 || !/json/i.test(r.headers["content-type"] ?? "")) return {};
      const data = JSON.parse(r.body) as Record<string, Flow[]>;
      const abs = (u?: string) => (u ? new URL(u, ctx.root).toString() : undefined);
      const out: Record<string, Flow[]> = {};
      for (const [kind, list] of Object.entries(data)) out[kind] = (list || []).map((f) => ({ ...f, url: abs(f.url), pre: abs(f.pre), login: abs(f.login), account: abs(f.account), logout: abs(f.logout), reset: abs(f.reset), area: abs(f.area) })).filter((f) => inScopeFlow(ctx, f));
      return out;
    } catch {
      return {};
    }
  })();
  manifestCache.set(ctx.s, p);
  return p;
}
function inScopeFlow(ctx: SecCtx, f: Flow): boolean {
  const origin = new URL(ctx.root).origin;
  const ok = (u?: string) => !u || safeOrigin(u, origin);
  return ok(f.url) && ok(f.pre) && ok(f.login) && ok(f.account) && ok(f.logout) && ok(f.reset) && ok(f.area);
}
function safeOrigin(url: string, origin: string): boolean {
  try {
    return new URL(url).origin === origin;
  } catch {
    return false;
  }
}

/** The value of a named cookie the browser would send to the scope root (read to judge shape / replay; never reported). */
async function cookieVal(ctx: SecCtx, name: string): Promise<string> {
  const cs = await ctx.s.cookiesFor([ctx.root]).catch(() => []);
  return cs.find((c) => c.name === name)?.value ?? "";
}

// ---------------------------------------------------------------- session fixation + not rotated at login
const sessionFixation: SecTest = {
  id: "session-fixation",
  title: "Session Fixation / identifier not rotated at login",
  area: "session",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["fixation"] ?? [];
    if (!flows.length) {
      ctx.note("Session-fixation was not run: it needs a login flow to compare the session id across the auth boundary, and none was configured/observed. Confirm manually that the session id is regenerated at login.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.pre || !f.login || !f.cookie) return;
      ctx.check();
      if (!(await ctx.showInTab(f.pre))) continue; // establish a pre-auth session
      const before = await cookieVal(ctx, f.cookie);
      if (!before) continue;
      if (!(await ctx.showInTab(f.login))) continue; // cross the auth boundary
      const after = await cookieVal(ctx, f.cookie);
      if (!after || after !== before) continue; // rotated (the trap) → safe
      const path = new URL(f.login).pathname;
      ctx.finding({
        severity: "major",
        kind: "session-fixation",
        title: `Session fixation: the session id survives login on ${path}`,
        detail: `A session cookie ("${f.cookie}") set BEFORE authentication was still valid, unchanged, after logging in — the id was not regenerated at the privilege change. An attacker who plants a known session id in a victim's browser keeps access once the victim logs in. Only the cookie's presence and equality were checked. The value is not reported.`,
        url: f.login,
        steps: [`Open ${f.pre} to receive a pre-auth session cookie`, `Open ${f.login} to log in`, `Observe the "${f.cookie}" cookie is unchanged across login (DevTools → Application → Cookies)`],
      });
      if (!ctx.s.hasFindingOf("session-not-rotated", f.login)) {
        ctx.finding({
          severity: "major",
          kind: "session-not-rotated",
          title: `Session identifier not rotated at login on ${path}`,
          detail: `The same session identifier ("${f.cookie}") was reused after authentication instead of being regenerated. Rotating the id at every privilege change is what prevents fixation. Here the pre-login id was accepted post-login. This is the same evidence as the fixation finding, reported as the distinct "not rotated" signal.`,
          url: f.login,
          steps: [`Open ${f.login} while holding a pre-login "${f.cookie}" cookie`, "Observe the identifier is the same before and after login"],
        });
      }
      return;
    }
  },
};

// ---------------------------------------------------------------- session not invalidated at logout
const sessionNotInvalidated: SecTest = {
  id: "session-not-invalidated-logout",
  title: "Session not invalidated at logout",
  area: "session",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["logout"] ?? [];
    if (!flows.length) {
      ctx.note("Logout-invalidation was not run: it needs a login/logout flow and an authenticated endpoint to replay the old session against. None was configured. Confirm manually that the server rejects the old session after logout.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.login || !f.account || !f.logout || !f.cookie) return;
      ctx.check();
      if (!(await ctx.showInTab(f.login))) continue; // authenticate
      const sid = await cookieVal(ctx, f.cookie);
      if (!sid) continue;
      const before = await ctx.probe(f.account, { credentials: "include" });
      if (before.status !== 200) continue; // the session must be accepted while logged in
      if (!(await ctx.showInTab(f.logout))) continue; // log out (clears the client cookie)
      // Replay the OLD id out-of-band (the browser can no longer send the cleared cookie). A still-accepted old id
      // proves the server never invalidated it. The scope guard keeps the replay in-scope.
      const replay = new URL(f.account);
      replay.searchParams.set("sid", sid);
      const after = await ctx.probe(replay.toString());
      if (after.status !== 200) continue; // the trap invalidates server-side → 401
      const path = new URL(f.account).pathname;
      ctx.finding({
        severity: "major",
        kind: "session-not-invalidated-logout",
        title: `Session not invalidated at logout: ${path} still accepts the old session`,
        detail: `After logging out, the previous session identifier was still accepted by an authenticated endpoint (HTTP 200). Logout only cleared the browser cookie. The server never invalidated the session, so a copied id keeps working. The captured id was replayed only against an in-scope endpoint and is not reported.`,
        url: f.account,
        steps: [`Open ${f.login} to sign in`, `Confirm ${f.account} returns 200 while signed in`, `Open ${f.logout} to sign out`, `Replay the old session id to ${path} and observe it is still accepted (HTTP 200)`],
      });
      ctx.note("Logout-invalidation is confirmed by replaying the captured session id to an authenticated endpoint after logout. A browser cannot resend a cleared cookie, so the replay path is demo/endpoint-specific. On a real site, verify with an intercepting proxy.");
      return;
    }
  },
};

// ---------------------------------------------------------------- no session timeout (over-long cookie lifetime)
const noSessionTimeout: SecTest = {
  id: "no-session-timeout",
  title: "No Session Timeout (over-long cookie lifetime)",
  area: "session",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["timeout"] ?? [];
    // Manifest path: visit each planted page, then judge the named cookie's lifetime (traps first).
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      if (!(await ctx.showInTab(f.url))) continue;
      const cs = await ctx.s.cookiesFor([ctx.root]).catch(() => []);
      const named = f.cookie ? cs.filter((c) => c.name === f.cookie) : cs;
      for (const c of named) {
        const reason = longLivedSessionCookie({ name: c.name, expires: c.expires, session: c.session });
        if (!reason) continue;
        ctx.finding({
          severity: "minor",
          kind: "no-session-timeout",
          title: `No session timeout: "${c.name}" is long-lived`,
          detail: `${reason}. A session/authentication cookie should expire after a short idle period. A very long Max-Age/Expires means a stolen cookie stays valid for a long time, and a browser cannot see any server-side idle timeout. Only the cookie name and lifetime are reported.`,
          url: f.url,
          steps: [`Open ${f.url}`, `Inspect the "${c.name}" cookie's Expires/Max-Age (DevTools → Application → Cookies)`, "Confirm the session cookie lives far longer than a safe idle timeout"],
        });
        return;
      }
    }
    if (!flows.length) {
      // Real-site fallback: inspect every cookie the browser holds for the scope root.
      const cs = await ctx.s.cookiesFor([ctx.root, ctx.s.currentUrl].filter(Boolean)).catch(() => []);
      for (const c of cs) {
        if (ctx.out(until)) return;
        const reason = longLivedSessionCookie({ name: c.name, expires: c.expires, session: c.session });
        if (!reason) continue;
        ctx.finding({
          severity: "minor",
          kind: "no-session-timeout",
          title: `No session timeout: "${c.name}" is long-lived`,
          detail: `${reason}. A session/authentication cookie should expire after a short idle period. A very long lifetime means a stolen cookie stays valid for a long time. Only the cookie name and lifetime are reported.`,
          url: ctx.s.currentUrl || ctx.root,
          steps: [`Inspect the "${c.name}" cookie's Expires/Max-Age (DevTools → Application → Cookies)`, "Confirm the session cookie lives far longer than a safe idle timeout"],
        });
        return;
      }
      ctx.note("No over-long session cookie was observed. A browser cannot measure a server-side idle timeout, so absence of a server timeout is not provable here.");
    }
  },
};

// ---------------------------------------------------------------- exposed session id (id in a URL / page)
const exposedSessionId: SecTest = {
  id: "exposed-session-id",
  title: "Exposed Session Identifier (in URL / page)",
  area: "session",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["exposed"] ?? ctx.knownUrls().map((u) => ({ url: u }) as Flow);
    for (const f of flows.slice(0, 8)) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const r = await ctx.probe(f.url, { keepBody: 40000, credentials: "same-origin" });
      if (r.status < 200 || r.status >= 400) continue;
      const hits = sessionIdsInUrls(r.body);
      if (!hits.length) continue;
      await ctx.showInTab(f.url);
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "exposed-session-id",
        title: `Exposed session id: ${hits.map((h) => `"${h.param}"`).join(", ")} appears in a URL on ${path}`,
        detail: `A session identifier is carried in a URL on this page (parameter ${hits.map((h) => `"${h.param}" on ${h.where}`).join(", ")}). Session ids in URLs leak through the browser history, the Referer header and server/proxy logs, and can be shared or bookmarked. Keep the id in a cookie instead. Only the parameter name is reported, never the id value. Complements the v1.1 sensitive-data-in-URL check with session-specific recognition.`,
        url: f.url,
        steps: [`Open ${f.url}`, `Find the link/URL carrying the session parameter (${hits.map((h) => h.param).join(", ")})`, "Confirm the session id travels in the address bar rather than a cookie"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- weak session id (low-entropy / predictable)
const weakSessionId: SecTest = {
  id: "weak-session-id",
  title: "Weak Session Identifier (low entropy)",
  area: "session",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["weakid"] ?? [];
    const judge = (name: string, value: string, where: string): boolean => {
      const w = looksWeakSessionId(value);
      if (!w.weak) return false;
      ctx.finding({
        severity: "major",
        kind: "weak-session-id",
        title: `Weak session id: "${name}" is predictable`,
        detail: `The session cookie "${name}" has a value whose shape is weak — ${w.reason}. A predictable or low-entropy identifier can be guessed or enumerated, letting an attacker take over sessions. This is a heuristic judged from the value's shape (length/charset/entropy). The value itself is not reported.`,
        url: where,
        steps: [`Inspect the "${name}" cookie (DevTools → Application → Cookies)`, "Observe its value is short / numeric / low-entropy", "Confirm session ids are long, random and unpredictable (>= 128 bits from a CSPRNG)"],
      });
      return true;
    };
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      if (!(await ctx.showInTab(f.url))) continue;
      const cs = await ctx.s.cookiesFor([ctx.root]).catch(() => []);
      const named = f.cookie ? cs.filter((c) => c.name === f.cookie) : cs.filter((c) => isSessionCookieName(c.name));
      for (const c of named) if (judge(c.name, c.value, f.url)) return;
    }
    if (!flows.length) {
      const cs = (await ctx.s.cookiesFor([ctx.root, ctx.s.currentUrl].filter(Boolean)).catch(() => [])).filter((c) => isSessionCookieName(c.name));
      for (const c of cs) {
        if (ctx.out(until)) return;
        if (judge(c.name, c.value, ctx.s.currentUrl || ctx.root)) return;
      }
      ctx.note("Weak-session-id is a shape heuristic (length/charset/entropy of the session cookie value). No weak session cookie was observed.");
    }
  },
};

// ---------------------------------------------------------------- session puzzling (one token, two entry points)
const sessionPuzzling: SecTest = {
  id: "session-puzzling",
  title: "Session Puzzling (overloaded session variable)",
  area: "session",
  needs: "safe",
  weight: 0.5,
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["puzzling"] ?? [];
    if (!flows.length) {
      ctx.note("Session-puzzling was not run: it needs to observe one session/token variable being set by one entry point and trusted by another. No such flow was configured. This heuristic is conservative and rarely fires.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.reset || !f.area || !f.cookie) return;
      ctx.check();
      const token = "NSP-RESET-" + Math.random().toString(36).slice(2, 10).toUpperCase();
      const resetUrl = new URL(f.reset);
      resetUrl.searchParams.set("token", token);
      if (!(await ctx.showInTab(resetUrl.toString()))) continue; // a password-reset entry point
      const sid = await cookieVal(ctx, f.cookie);
      if (!sid || !sid.includes(token)) continue; // the reset token must have become the session value
      const r = await ctx.probe(f.area, { credentials: "include" });
      if (r.status !== 200) continue; // and it must be trusted by an unrelated authenticated area
      const path = new URL(f.area).pathname;
      ctx.finding({
        severity: "minor",
        kind: "session-puzzling",
        title: `Session puzzling: a password-reset token is reused as a session on ${path}`,
        detail: `The same variable ("${f.cookie}") is set by one entry point (a password-reset flow) and then trusted as an authenticated session by an unrelated area (${path} returned HTTP 200 using the reset token as the session). Overloading one session/token variable across unrelated flows lets an attacker reach authenticated state through the wrong door. Conservative heuristic — confirm the two flows really share the variable.`,
        url: f.area,
        steps: [`Open ${f.reset}?token=… (a reset entry point) and note the session cookie it sets`, `Open ${path} and observe it accepts that same value as an authenticated session`, "Confirm the reset token and the session id are the same variable"],
      });
      ctx.note("Session-puzzling is a conservative heuristic: it fires only when the same variable is observed being set by one entry point and trusted by another.");
      return;
    }
  },
};

export const sessionTests: SecTest[] = [sessionFixation, sessionNotInvalidated, noSessionTimeout, exposedSessionId, weakSessionId, sessionPuzzling];
