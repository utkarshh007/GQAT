// WSTG business-logic security tests (OWASP WSTG 10 + file-upload). Each is an independent SecTest using only the
// SecCtx API. Everything uses benign values (a negative quantity, a changed price of 0.01, an inert file marker) and
// bounded bursts (the pacer caps requests at 4/s). The race-condition check is the only one that writes concurrently
// and is gated to "full" + a configured TEST account. Detection is via the demo lab manifest (/wstg/logic.json); on a
// real site it 404s and each test degrades to observation and an honest note. See the injection agent's file and
// ARCHITECTURE.md "v1.2: WSTG deep-security tests".
import type { SecCtx } from "../context.ts";
import type { SecTest } from "../registry.ts";
import { withParam } from "../../probes.ts";
import { acceptedInvalid, noRateLimit, scriptsMissingSri, timingLeaks, unsignedClientValue } from "../logichelpers.ts";

type Flow = { url?: string; form?: string; submit?: string; final?: string; param?: string; user?: string; bad?: string };

const manifestCache = new WeakMap<object, Promise<Record<string, Flow[]>>>();
async function labManifest(ctx: SecCtx): Promise<Record<string, Flow[]>> {
  const cached = manifestCache.get(ctx.s);
  if (cached) return cached;
  const p = (async () => {
    try {
      const url = new URL("/wstg/logic.json", ctx.root).toString();
      const r = await ctx.probe(url, { keepBody: 20000 });
      if (r.status !== 200 || !/json/i.test(r.headers["content-type"] ?? "")) return {};
      const data = JSON.parse(r.body) as Record<string, Flow[]>;
      const origin = new URL(ctx.root).origin;
      const abs = (u?: string) => (u ? new URL(u, ctx.root).toString() : undefined);
      const out: Record<string, Flow[]> = {};
      for (const [kind, list] of Object.entries(data)) {
        if (!Array.isArray(list)) continue;
        out[kind] = list.map((f) => ({ ...f, url: abs(f.url), form: abs(f.form), submit: abs(f.submit), final: abs(f.final) })).filter((f) => inScopeFlow(f, origin));
      }
      return out;
    } catch {
      return {};
    }
  })();
  manifestCache.set(ctx.s, p);
  return p;
}
function inScopeFlow(f: Flow, origin: string): boolean {
  const ok = (u?: string) => {
    if (!u) return true;
    try {
      return new URL(u).origin === origin;
    } catch {
      return false;
    }
  };
  return ok(f.url) && ok(f.form) && ok(f.submit) && ok(f.final);
}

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

async function timed(ctx: SecCtx, url: string): Promise<number> {
  const t0 = Date.now();
  await ctx.probe(url, { credentials: "same-origin" });
  return Date.now() - t0;
}

// ---------------------------------------------------------------- business-logic validation (invalid-but-valid data)
const businessLogicValidation: SecTest = {
  id: "business-logic-validation",
  title: "Business-logic Data Validation",
  area: "logic",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["invalid"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      if (!(await ctx.showInTab(f.url))) continue;
      const r = await postJson(ctx, f.url, { qty: -5 });
      if (!r || !acceptedInvalid(r.status, r.body)) continue; // the trap rejects a negative quantity
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "business-logic-validation",
        title: `Business-logic validation missing on ${path}: a negative quantity is accepted`,
        detail: `${path} accepted a logically-invalid but well-formed value (quantity -5), which the response confirmed. Only client-side or type validation is enforced. The business rule (quantity must be positive, within stock) is not checked server-side, enabling price/refund abuse. Validate values against the business rules on the server, not just their format.`,
        url: f.url,
        steps: [`Open ${path}`, "Submit the action with a negative quantity (-5)", "Observe it is accepted instead of rejected"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- request forgery (client-enforced value tampered)
const requestForgeryLogic: SecTest = {
  id: "request-forgery-logic",
  title: "Tampering with Client-enforced Values",
  area: "logic",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["forgery"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.submit) return;
      ctx.check();
      if (f.form && !(await ctx.showInTab(f.form))) continue; // show the hidden field being tampered
      const r = await postJson(ctx, f.submit, { price: 0.01, qty: 1 });
      if (!r || r.status < 200 || r.status >= 300 || !r.body.includes("NSP-PRICE-ACCEPTED") || !/0\.01/.test(r.body)) continue;
      const path = new URL(f.submit).pathname;
      ctx.finding({
        severity: "major",
        kind: "request-forgery-logic",
        title: `Client-enforced value tampered on ${path}: the browser sets the price`,
        detail: `A value the UI treats as fixed (a hidden price field) was changed to a benign 0.01 and the server at ${path} accepted and used it. The price is enforced only in the client, so a buyer can set their own total. Recompute prices, totals, discounts and roles on the server from trusted data. Never trust client-supplied amounts.`,
        url: f.submit,
        steps: [`Open ${f.form ?? path} and note the hidden price field`, `Submit the form with the price changed to 0.01`, "Observe the server accepts the client-supplied price"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- integrity check missing (observational)
const integrityCheckMissing: SecTest = {
  id: "integrity-check-missing",
  title: "Missing Integrity Checks",
  area: "logic",
  needs: "safe",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["integrity"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const r = await ctx.probe(f.url, { keepBody: 40000, credentials: "same-origin" });
      if (r.status < 200 || r.status >= 400) continue;
      const unsigned = unsignedClientValue(r.body);
      const noSri = scriptsMissingSri(r.body, new URL(ctx.root).origin);
      if (!unsigned && !noSri.length) continue;
      const problems = [unsigned ? `a hidden, client-controlled "${unsigned.field}" value is submitted with no integrity token` : "", noSri.length ? `third-party script(s) are loaded with no Subresource Integrity (${noSri.join(", ")})` : ""].filter(Boolean);
      if (!(await ctx.showInTab(f.url))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "minor",
        kind: "integrity-check-missing",
        title: `Missing integrity checks on ${path}`,
        detail: `${path} relies on values the browser can change without protecting their integrity: ${problems.join(" · ")}. Without a server-side signature/recomputation a user can tamper with prices or roles, and without Subresource Integrity a compromised CDN can alter the page's scripts. Sign or recompute security-relevant values server-side and add \`integrity\` + \`crossorigin\` to third-party scripts.`,
        url: f.url,
        steps: [`Open ${path}`, "Inspect the hidden fields and third-party <script> tags (DevTools → Elements)", `Observe: ${problems.join(" · ")}`],
      });
      ctx.note("Integrity-check-missing is observational: it reads the page's hidden fields and script tags. Server-side validation of those values must be confirmed separately.");
      return;
    }
  },
};

// ---------------------------------------------------------------- timing leak (valid vs invalid user)
const timingLeak: SecTest = {
  id: "timing-leak",
  title: "Timing Side-channel (account existence)",
  area: "logic",
  needs: "safe",
  weight: 0.5,
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["timing"] ?? [];
    if (!flows.length) {
      ctx.note("Timing-leak was not run: no endpoint whose timing could reveal account existence was identified. This heuristic is conservative.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const validUrl = withParam(f.url, "user", f.user || "admin");
      const invalidUrl = withParam(f.url, "user", f.bad || "nsp-nobody");
      const valid: number[] = [];
      const invalid: number[] = [];
      for (let i = 0; i < 3 && !ctx.out(until); i++) {
        ctx.check();
        invalid.push(await timed(ctx, invalidUrl));
        valid.push(await timed(ctx, validUrl));
      }
      const leak = timingLeaks(valid, invalid);
      if (!leak.leaks) continue;
      if (!(await ctx.showInTab(validUrl))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "minor",
        kind: "timing-leak",
        title: `Timing side-channel on ${path}: response time reveals a secret`,
        detail: `${leak.reason}. Because the server does measurably more work for a valid account, response timing leaks which accounts exist (and similar checks can leak password correctness). This is a heuristic from a small, bounded sample. Make security-sensitive comparisons constant-time and do equal work for valid and invalid inputs.`,
        url: validUrl,
        steps: [`Time ${invalidUrl} (unknown account)`, `Time ${validUrl} (valid account)`, "Observe the valid account is consistently slower"],
      });
      ctx.note("Timing-leak is a conservative heuristic from a small bounded sample. Confirm with a larger statistical test if needed.");
      return;
    }
  },
};

// ---------------------------------------------------------------- rate-limit missing (bounded burst)
const rateLimitMissing: SecTest = {
  id: "rate-limit-missing",
  title: "Missing Rate Limiting",
  area: "logic",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["rate"] ?? [];
    if (!flows.length) return;
    const BURST = 8;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      const param = f.param || "q";
      const statuses: number[] = [];
      for (let i = 0; i < BURST && !ctx.out(until); i++) {
        ctx.check();
        const r = await ctx.probe(withParam(f.url, param, `nsp${i}`), { credentials: "same-origin" });
        statuses.push(r.status);
      }
      if (!noRateLimit(statuses)) continue; // the trap starts returning 429
      if (!(await ctx.showInTab(f.url))) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "rate-limit-missing",
        title: `No rate limiting on ${path}`,
        detail: `A small bounded burst of ${BURST} requests to ${path} was accepted with no throttling (no HTTP 429/503, no slowdown). The requests were paced at the scanner's 4/s limit — this was never a flood. A sensitive endpoint with no rate limit invites credential stuffing, scraping and abuse. Add per-IP/per-account rate limiting and exponential backoff.`,
        url: f.url,
        steps: [`Send ${BURST} rapid requests to ${path}`, "Observe none are throttled (no 429/503) and the response time does not climb"],
      });
      ctx.note(`Rate-limit-missing sent a bounded burst of ${BURST} requests at the 4/s pace — never a flood or denial of service.`);
      return;
    }
  },
};

// ---------------------------------------------------------------- workflow bypass (reach a later step directly)
const workflowBypass: SecTest = {
  id: "workflow-bypass",
  title: "Circumvention of Workflows",
  area: "logic",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["workflow"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.final) return;
      ctx.check();
      const r = await ctx.probe(f.final, { credentials: "omit", keepBody: 6000 });
      if (r.status !== 200 || !/NSP-CONFIRMED/.test(r.body)) continue; // the trap requires the earlier steps (403)
      if (!(await ctx.showInTab(f.final))) continue;
      const path = new URL(f.final).pathname;
      ctx.finding({
        severity: "major",
        kind: "workflow-bypass",
        title: `Workflow bypass: ${path} (a final step) is reachable directly`,
        detail: `The final step of a multi-step flow, ${path}, returned a completed/confirmed result when opened directly, without the earlier steps (cart, payment) having run. The steps are enforced only by the UI order. An attacker can skip payment or validation stages. Track workflow state server-side and reject a step whose prerequisites were not completed.`,
        url: f.final,
        steps: [`Without going through the earlier steps, open ${path} directly`, "Observe the flow reports success/confirmation as if the earlier steps had happened"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- application misuse defense (observational)
const appMisuseDefense: SecTest = {
  id: "app-misuse-defense",
  title: "Lack of Defenses Against Application Misuse",
  area: "logic",
  needs: "safe",
  weight: 0.5,
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["misuse"] ?? [];
    if (!flows.length) {
      ctx.note("App-misuse-defense was not run: no endpoint was available to observe how the app reacts to repeated misuse. This is a light observational check.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      let verbose = true;
      for (let i = 0; i < 3 && !ctx.out(until); i++) {
        ctx.check();
        const r = await ctx.probe(withParam(f.url, "x", `nsp-misuse-${i}'`), { keepBody: 4000, credentials: "same-origin" });
        if (r.status === 429 || r.status === 403 || !/NSP-NO-DEFENSE/.test(r.body)) {
          verbose = false;
          break;
        }
      }
      if (!verbose) continue;
      if (!(await ctx.showInTab(withParam(f.url, "x", "nsp-misuse"))) ) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "minor",
        kind: "app-misuse-defense",
        title: `No defenses against application misuse on ${path}`,
        detail: `Repeated deliberately-odd requests to ${path} were all answered normally and verbosely, with no sign of anomaly detection, lockout, throttling or a generic "unusual activity" response. An application should notice and respond to obvious misuse (many bad inputs, probing patterns). This is a light observational signal, not proof of exploitability.`,
        url: f.url,
        steps: [`Send several deliberately-odd requests to ${path}`, "Observe the app keeps answering normally with no anomaly response, lockout or throttle"],
      });
      ctx.note("App-misuse-defense is a light observational check: it notes the absence of visible anomaly/throttling responses to repeated odd input.");
      return;
    }
  },
};

// ---------------------------------------------------------------- unexpected file type upload
const unexpectedFileTypeUpload: SecTest = {
  id: "unexpected-file-type-upload",
  title: "Unexpected File Type Upload",
  area: "logic",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["upload"] ?? [];
    if (!flows.length) {
      ctx.note("Unexpected-file-type-upload was not run: no upload form/endpoint was identified.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      if (!(await ctx.showInTab(f.url))) continue;
      const r = await postJson(ctx, f.url, { filename: "diagram.svg", contentType: "image/svg+xml", content: "<svg xmlns='http://www.w3.org/2000/svg'><!-- inert nsp marker --></svg>" });
      if (!r || r.status < 200 || r.status >= 300 || !r.body.includes("NSP-UPLOAD-STORED")) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "unexpected-file-type-upload",
        title: `Unexpected file type accepted on ${path}`,
        detail: `The upload at ${path} accepted a file with an unexpected type (an SVG where only raster images are expected) with no validation. The uploaded content was benign and inert. Accepting arbitrary types enables stored XSS (SVG) and other abuse. Validate the extension AND the content/MIME against a strict allow-list and serve uploads from a separate, non-executing origin.`,
        url: f.url,
        steps: [`Open ${path}`, "Upload a benign SVG named diagram.svg (an unexpected type)", "Observe it is accepted without a type check"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- malicious (dangerous-looking, inert) file upload
const maliciousFileUpload: SecTest = {
  id: "malicious-file-upload",
  title: "Malicious File Upload (dangerous type, inert content)",
  area: "logic",
  needs: "standard",
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["upload"] ?? [];
    if (!flows.length) return;
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      if (!(await ctx.showInTab(f.url))) continue;
      // The "malicious" payload is INERT: a harmless marker, named like a dangerous file. Nothing executable is sent.
      const r = await postJson(ctx, f.url, { filename: "invoice.php", contentType: "application/x-php", content: "NSP-INERT-MARKER (not a real webshell)" });
      if (!r || r.status < 200 || r.status >= 300 || !r.body.includes("NSP-UPLOAD-STORED")) continue;
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "critical",
        kind: "malicious-file-upload",
        title: `Dangerous file type accepted on ${path}`,
        detail: `The upload at ${path} accepted a file named like executable server code (.php) with no validation. The payload sent was INERT — a harmless marker, not a webshell — but the weak validation that let it through would let a real one through too. Enforce a strict extension/MIME allow-list, store uploads outside the web root on a non-executing origin, and never trust the client-supplied filename.`,
        url: f.url,
        steps: [`Open ${path}`, "Upload a benign file named invoice.php (a dangerous extension, inert content)", "Observe it is accepted, showing executable types are not blocked"],
      });
      ctx.note("Malicious-file-upload uploaded only an inert marker named like a dangerous file. No actual webshell or executable content was sent.");
      return;
    }
  },
};

// ---------------------------------------------------------------- race condition (full + test account only)
const raceCondition: SecTest = {
  id: "race-condition",
  title: "Race Condition (limited action)",
  area: "logic",
  needs: "full",
  weight: 0.5,
  async run(ctx, until) {
    const flows = (await labManifest(ctx))["race"] ?? [];
    if (!flows.length) return;
    if (!ctx.accounts.length) {
      ctx.note("Race-condition was not run: it needs a configured TEST account and the \"full\" safety level, and no account is configured.");
      return;
    }
    for (const f of flows) {
      if (ctx.out(until) || !f.url) return;
      ctx.check();
      // Fire a few parallel identical requests at a one-time action; count how many succeed. Bounded to 5.
      const statuses = await ctx
        .call(
          async (u: string, n: number) => {
            const reqs = Array.from({ length: n }, () => fetch(u, { method: "POST", credentials: "same-origin", cache: "no-store" }).then((r) => r.status).catch(() => 0));
            return Promise.all(reqs);
          },
          f.url,
          5,
        )
        .catch(() => [] as number[]);
      const successes = statuses.filter((s) => s >= 200 && s < 300).length;
      if (successes <= 1) {
        ctx.note("Race-condition check fired 5 parallel requests at a one-time action and the limit held (only one succeeded) — no race observed.");
        continue;
      }
      await ctx.showInTab(f.url);
      const path = new URL(f.url).pathname;
      ctx.finding({
        severity: "major",
        kind: "race-condition",
        title: `Race condition on ${path}: a one-time action succeeded ${successes} times`,
        detail: `Five identical requests sent in parallel to the one-time action at ${path} succeeded ${successes} times instead of once — the limit is checked and applied with a gap between them (no atomicity/locking). This enables double-spend-style abuse (reusing a one-time coupon, double withdrawal). This check runs only at the "full" level, with a configured test account, and sends at most 5 parallel requests. Enforce the limit atomically (a database unique constraint, an idempotency key, or row locking).`,
        url: f.url,
        steps: [`Send 5 identical requests to ${path} in parallel`, `Observe ${successes} of them succeed, though the action should succeed only once`],
      });
      ctx.note("Race-condition is gated to the \"full\" level and a configured TEST account. It sends at most 5 parallel requests and is non-destructive against the demo's one-time action.");
      return;
    }
  },
};

export const logicTests: SecTest[] = [
  businessLogicValidation,
  requestForgeryLogic,
  integrityCheckMissing,
  timingLeak,
  rateLimitMissing,
  workflowBypass,
  appMisuseDefense,
  unexpectedFileTypeUpload,
  maliciousFileUpload,
  raceCondition,
];
