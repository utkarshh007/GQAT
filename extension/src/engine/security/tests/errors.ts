// WSTG error-handling-area security tests (OWASP WSTG 08). Safe GET probes: fetch error-triggering URLs and look for
// revealing framework error pages or verbose stack-trace/version leaks in the body. Does not duplicate the existing
// stack-trace / api-stack-trace kinds from other modes. See ARCHITECTURE.md "v1.2: WSTG deep-security tests".
import type { SecCtx } from "../context.ts";
import type { SecTest } from "../registry.ts";
import { withParam } from "../../probes.ts";
import { frameworkErrorPage, verboseLeak } from "../errorhelpers.ts";

type LabTarget = { url: string; param?: string };

const manifestCache = new WeakMap<object, Promise<Record<string, LabTarget[]>>>();
async function labManifest(ctx: SecCtx): Promise<Record<string, LabTarget[]>> {
  const cached = manifestCache.get(ctx.s);
  if (cached) return cached;
  const p = (async () => {
    try {
      const url = new URL("/wstg/errors.json", ctx.root).toString();
      const r = await ctx.probe(url, { keepBody: 20000 });
      if (r.status !== 200 || !/json/i.test(r.headers["content-type"] ?? "")) return {};
      const data = JSON.parse(r.body) as Record<string, LabTarget[]>;
      const out: Record<string, LabTarget[]> = {};
      const origin = new URL(ctx.root).origin;
      for (const [kind, list] of Object.entries(data)) {
        out[kind] = (list || [])
          .map((e) => ({ url: new URL(e.url, ctx.root).toString(), param: e.param }))
          .filter((e) => {
            try {
              return new URL(e.url).origin === origin;
            } catch {
              return false;
            }
          });
      }
      return out;
    } catch {
      return {};
    }
  })();
  manifestCache.set(ctx.s, p);
  return p;
}

/** URLs to probe for an error: the manifest's list, plus a few discovered params fed a quote to provoke an error. */
async function errorTargets(ctx: SecCtx, kind: string): Promise<string[]> {
  const lab = (await labManifest(ctx))[kind] ?? [];
  const urls = lab.map((t) => (t.param ? withParam(t.url, t.param, "'\"<>") : t.url));
  for (const t of ctx.paramTargets(6)) urls.push(withParam(t.url, t.param, "'\"<>%00"));
  return [...new Set(urls)].slice(0, 12);
}

// ---------------------------------------------------------------- error code disclosure (framework/debug pages)
const errorCodeDisclosure: SecTest = {
  id: "error-code-disclosure",
  title: "Error Code / Debug Page Disclosure",
  area: "error-handling",
  needs: "safe",
  async run(ctx, until) {
    for (const url of await errorTargets(ctx, "error-code")) {
      if (ctx.out(until)) return;
      ctx.check();
      const r = await ctx.probe(url, { keepBody: 20000, credentials: "same-origin" });
      if (!r.body) continue;
      const label = frameworkErrorPage(r.body);
      if (!label) continue;
      if (ctx.s.hasFindingOf("error-code-disclosure", url)) continue;
      await ctx.showInTab(url);
      ctx.finding({
        severity: "major",
        kind: "error-code-disclosure",
        title: `Detailed error page disclosed on ${new URL(url).pathname} (HTTP ${r.status})`,
        detail: `Triggering an error returned ${label} instead of a plain message — it reveals the framework and internal detail. Showing debug/framework error pages to visitors leaks how the system is built (follow the error-handling checklist).`,
        url,
        steps: [`Open ${url}`, `Observe the response is ${label} (framework/debug error) rather than a friendly, generic error`],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- verbose error (stack trace / path / version leak)
const verboseError: SecTest = {
  id: "verbose-error",
  title: "Verbose Error Message",
  area: "error-handling",
  needs: "safe",
  async run(ctx, until) {
    for (const url of await errorTargets(ctx, "verbose")) {
      if (ctx.out(until)) return;
      ctx.check();
      const r = await ctx.probe(url, { keepBody: 20000, credentials: "same-origin" });
      if (!r.body) continue;
      const leak = verboseLeak(r.body);
      if (!leak) continue;
      // Do not duplicate the stack-trace / api-stack-trace kinds already raised elsewhere for this page, nor a
      // framework debug page already reported as error-code-disclosure.
      if (ctx.s.hasFindingOf("verbose-error", url) || ctx.s.hasFindingOf("stack-trace", url) || ctx.s.hasFindingOf("api-stack-trace", url) || ctx.s.hasFindingOf("error-code-disclosure", url)) continue;
      await ctx.showInTab(url);
      ctx.finding({
        severity: "major",
        kind: "verbose-error",
        title: `Verbose error leaks ${leak.what} on ${new URL(url).pathname}`,
        detail: `A response body exposed ${leak.what} ("${leak.phrase}"). Technical detail like this helps an attacker map the system and target known weaknesses in the exact versions you run. Only the matched phrase is shown here.`,
        url,
        steps: [`Open ${url}`, `Observe the response body reveals ${leak.what} ("${leak.phrase}")`],
      });
      return;
    }
  },
};

export const errorTests: SecTest[] = [errorCodeDisclosure, verboseError];
