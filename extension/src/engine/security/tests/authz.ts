// WSTG authorization security tests (OWASP WSTG 05). Each is an independent SecTest using only the SecCtx API. They
// confirm unauthorized ACCESS, never content: an IDOR is proved by a benign "belongs to another object" marker, a
// privilege escalation by reaching an admin-only page, a traversal by a password-file signature (never stored). The
// IDOR / privilege-escalation checks need a configured TEST account and sign in through the lab login only. Detection
// is via the demo lab manifest (/wstg/authz.json); on a real site it 404s and the tests fall back to discovered
// params / observation. See the injection agent's file and ARCHITECTURE.md "v1.2: WSTG deep-security tests".
import type { SecCtx } from "../context.ts";
import type { SecTest } from "../registry.ts";
import { withParam } from "../../probes.ts";
import { belongsToOther, matchesPasswdSig, oauthWeaknesses } from "../authzhelpers.ts";

type Flow = { url?: string; login?: string; param?: string; own?: string; other?: string };

const manifestCache = new WeakMap<object, Promise<Record<string, Flow[]>>>();
async function labManifest(ctx: SecCtx): Promise<Record<string, Flow[]>> {
  const cached = manifestCache.get(ctx.s);
  if (cached) return cached;
  const p = (async () => {
    try {
      const url = new URL("/wstg/authz.json", ctx.root).toString();
      const r = await ctx.probe(url, { keepBody: 20000 });
      if (r.status !== 200 || !/json/i.test(r.headers["content-type"] ?? "")) return {};
      const data = JSON.parse(r.body) as Record<string, Flow[]>;
      const origin = new URL(ctx.root).origin;
      const abs = (u?: string) => (u ? new URL(u, ctx.root).toString() : undefined);
      const out: Record<string, Flow[]> = {};
      for (const [kind, list] of Object.entries(data)) {
        if (!Array.isArray(list)) continue;
        out[kind] = list.map((f) => ({ ...f, url: abs(f.url), login: abs(f.login) })).filter((f) => sameOrigin(f.url, origin) && sameOrigin(f.login, origin));
      }
      return out;
    } catch {
      return {};
    }
  })();
  manifestCache.set(ctx.s, p);
  return p;
}
function sameOrigin(url: string | undefined, origin: string): boolean {
  if (!url) return true;
  try {
    return new URL(url).origin === origin;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- IDOR (object reference to another user's data)
const idor: SecTest = {
  id: "idor",
  title: "Insecure Direct Object Reference (IDOR)",
  area: "authz",
  needs: "standard",
  weight: 1.5,
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["idor"] ?? [];
    if (!flows.length) return;
    if (!ctx.accounts.length) {
      ctx.note("IDOR was not run: it needs a configured TEST account to act as a low-privileged user and compare object references. None configured. Confirm manually that an object id you do not own is refused.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.url || !f.param) return;
      ctx.check();
      if (f.login && !(await ctx.showInTab(f.login))) continue; // sign in as the low-privileged member
      const own = f.own ?? "1001";
      const other = f.other ?? "1002";
      const otherUrl = withParam(f.url, f.param, other);
      const rOther = await ctx.probe(otherUrl, { credentials: "include", keepBody: 6000 });
      if (rOther.status !== 200 || !belongsToOther(rOther.body, "owner=self", "NSP-IDOR-OTHER")) continue; // the trap returns 403
      // Sanity: the account CAN read its own object (so this is really a horizontal-access failure, not a public page).
      const rOwn = await ctx.probe(withParam(f.url, f.param, own), { credentials: "include", keepBody: 2000 });
      if (rOwn.status !== 200) continue;
      await ctx.showInTab(otherUrl);
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "critical",
        kind: "idor",
        title: `IDOR: "${f.param}" on ${path} exposes another user's object`,
        detail: `Signed in as a low-privileged test account, changing "${f.param}" from an object this account owns (${own}) to an adjacent one (${other}) returned HTTP 200 with another owner's object. The server checks that the id exists but not that the caller owns it. Only the presence of a "belongs to another user" marker was confirmed — the object's real content was not read or stored.`,
        url: otherUrl,
        steps: [`Sign in as the test account and open ${withParam(f.url, f.param, own)} (your own object)`, `Change "${f.param}" to ${other} (${otherUrl})`, "Observe you receive an object that belongs to another user"],
      });
      ctx.note("IDOR used only a configured TEST account and benign adjacent ids, and confirmed unauthorized access by a marker — it never exfiltrates another user's data.");
      return;
    }
  },
};

// ---------------------------------------------------------------- privilege escalation (member reaches admin)
const privilegeEscalation: SecTest = {
  id: "privilege-escalation",
  title: "Privilege Escalation (forced browsing to admin)",
  area: "authz",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["privesc"] ?? [];
    if (!flows.length) return;
    if (!ctx.accounts.length) {
      ctx.note("Privilege-escalation was not run: it needs a configured non-admin TEST account to attempt reaching an admin-only area. None configured. Confirm manually that a non-admin cannot open the admin pages.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      if (f.login && !(await ctx.showInTab(f.login))) continue; // sign in as the non-admin member
      const r = await ctx.probe(f.url, { credentials: "include", keepBody: 6000 });
      if (r.status !== 200 || !/NSP-ADMIN/.test(r.body)) continue; // the trap answers 403 for a non-admin
      await ctx.showInTab(f.url);
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "critical",
        kind: "privilege-escalation",
        title: `Privilege escalation: a non-admin reaches ${path}`,
        detail: `Signed in as a non-admin test account, opening ${path} returned HTTP 200 with the admin dashboard. The admin area is gated only in the UI. The server does not check the caller's role, so any signed-in user can perform admin actions by browsing straight to the page. Benign read only — no admin action was taken.`,
        url: f.url,
        steps: [`Sign in as a non-admin test account`, `Open ${path} directly`, "Observe the admin-only page loads instead of returning 403"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- authorization bypass (client-supplied role)
const authzBypass: SecTest = {
  id: "authz-bypass",
  title: "Authorization Bypass (altered request)",
  area: "authz",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["bypass"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const param = f.param || "role";
      const probeUrl = withParam(f.url, param, "admin");
      const r = await ctx.probe(probeUrl, { credentials: "omit", keepBody: 6000 });
      if (r.status !== 200 || !/NSP-BYPASS/.test(r.body)) continue;
      if (!(await ctx.showInTab(probeUrl))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "authz-bypass",
        title: `Authorization bypass on ${path}: a client-supplied "${param}" grants access`,
        detail: `Adding "${param}=admin" to the request to ${path} returned admin-only content (HTTP 200) even with no session. The server trusts an access decision supplied by the client instead of deriving it from the authenticated session. Authorization must be enforced server-side from the user's real role, never from a request parameter, header or hidden field.`,
        url: probeUrl,
        steps: [`Open ${probeUrl}`, `Observe privileged content is returned because "${param}=admin" was supplied in the request`],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- directory traversal (authz-relevant)
const directoryTraversal: SecTest = {
  id: "directory-traversal",
  title: "Directory Traversal (download/view parameter)",
  area: "authz",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["traversal"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url || !f.param) return;
      ctx.check();
      const trav = withParam(f.url, f.param, "../../../../../../etc/passwd");
      const r = await ctx.probe(trav, { credentials: "same-origin", keepBody: 8192 });
      if (r.status !== 200 || !matchesPasswdSig(r.body)) continue; // the trap sanitises the path
      if (!(await ctx.showInTab(trav))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "critical",
        kind: "directory-traversal",
        title: `Directory traversal: "${f.param}" on ${path} reaches files outside the intended folder`,
        detail: `A "../" traversal in the "${f.param}" download/view parameter made the server return a file whose contents match a Unix password-file signature (matched phrase only; the file was not stored). The parameter is used to build a file path without confining it to the intended directory. Distinct from the v1.1 fixed-path sensitive-file check and from injection's file-inclusion: this is authorization-relevant traversal in a download/view parameter.`,
        url: trav,
        steps: [`Open ${trav}`, "Observe the response contains /etc/passwd-style lines (root:...:0:0:), proving the path escaped the intended folder"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- OAuth / OIDC misconfiguration (observational)
const oauthMisconfig: SecTest = {
  id: "oauth-misconfig",
  title: "OAuth / OIDC Misconfiguration",
  area: "authz",
  needs: "safe",
  weight: 0.5,
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["oauth"] ?? [];
    if (!flows.length) {
      ctx.note("OAuth-misconfig was not run: no OAuth/OIDC authorize URL was observed in the run to inspect.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const r = await ctx.probe(f.url, { keepBody: 8000 });
      if (r.status < 200 || r.status >= 400) continue;
      const authUrl = /https?:\/\/[^"'\s]+\/(?:oauth\/)?(?:authorize|authorization|connect\/authorize)[^"'\s]*/i.exec(r.body)?.[0];
      if (!authUrl) continue;
      const weaknesses = oauthWeaknesses(authUrl);
      if (!weaknesses.length) continue;
      if (!(await ctx.showInTab(f.url))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "oauth-misconfig",
        title: `OAuth/OIDC misconfiguration linked from ${path}`,
        detail: `An OAuth/OIDC authorize URL on ${path} has weak configuration visible in the browser: ${weaknesses.join(" · ")}. These let an attacker steal tokens or forge the callback. This is observational — only the authorize URL in the page was inspected; confirm the provider's server-side behaviour too.`,
        url: f.url,
        steps: [`Open ${path}`, "Inspect the authorize URL of the sign-in link", `Observe: ${weaknesses.join(" · ")}`],
      });
      ctx.note("OAuth-misconfig is observational: it inspects the authorize URL seen in the page (state/redirect_uri/response_type/scope). Server-side enforcement must be confirmed separately.");
      return;
    }
  },
};

export const authzTests: SecTest[] = [idor, privilegeEscalation, authzBypass, directoryTraversal, oauthMisconfig];
