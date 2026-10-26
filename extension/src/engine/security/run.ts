// Runs the registered WSTG security tests after the security mode's built-in VAPT checks. Tests are grouped by area,
// each area gets a slice of the remaining budget, and only tests the current safety level permits run. A test that
// throws is logged and skipped; StopError propagates. Pure orchestration — the tests do the work.
import { SecCtx } from "./context.ts";
import { allowedAt, SEC_AREAS, type SecArea, type SecTest } from "./registry.ts";
import { SEC_TESTS } from "./tests/index.ts";
import { StopError } from "../session.ts";

const AREA_NAME: Record<SecArea, string> = {
  injection: "injection (SQL/NoSQL/command/XXE/SSRF/…)",
  "client-side": "client-side (XSS, HTML/CSS injection, postMessage, storage, WebSockets)",
  session: "session management",
  authn: "authentication",
  authz: "authorization",
  logic: "business logic and file upload",
  crypto: "transport and cryptography",
  "error-handling": "error handling",
};

/** Runs every applicable security test within `deadline`. `ctx` carries the page snapshots the mode already took. */
export async function runSecTests(ctx: SecCtx, deadline: number): Promise<void> {
  const level = ctx.safety;
  const applicable = SEC_TESTS.filter((t) => allowedAt(t.needs, level));
  const skippedForSafety = SEC_TESTS.filter((t) => !allowedAt(t.needs, level));
  if (skippedForSafety.length) {
    ctx.note(`${skippedForSafety.length} deeper test(s) need a higher safety level and were not run at "${level}": ${skippedForSafety.map((t) => t.title).slice(0, 8).join(", ")}${skippedForSafety.length > 8 ? "…" : ""}.`);
  }
  const byArea = new Map<SecArea, SecTest[]>();
  for (const t of applicable) byArea.set(t.area, [...(byArea.get(t.area) ?? []), t]);
  const areas = SEC_AREAS.filter((a) => byArea.has(a));
  for (let i = 0; i < areas.length; i++) {
    ctx.check();
    const area = areas[i]!;
    const tests = byArea.get(area)!;
    const left = deadline - Date.now();
    if (left < 2000) {
      ctx.s.partialCheck("vapt", `Ran out of time before the ${AREA_NAME[area]} tests.`);
      continue;
    }
    const areaEnd = Date.now() + left / (areas.length - i);
    const totalWeight = tests.reduce((a, t) => a + (t.weight ?? 1), 0);
    for (let j = 0; j < tests.length; j++) {
      const t = tests[j]!;
      ctx.check();
      const tleft = areaEnd - Date.now();
      if (tleft < 1200) break;
      const until = Date.now() + Math.max(1200, (tleft * (t.weight ?? 1)) / tests.slice(j).reduce((a, x) => a + (x.weight ?? 1), 0));
      try {
        ctx.s.trail = [];
        await t.run(ctx, Math.min(until, deadline));
      } catch (e) {
        if (e instanceof StopError || ctx.s.stoppedFlag) throw e;
        ctx.s.say(`Security test "${t.title}" hit a problem and moved on: ${(e as Error).message}`);
      }
    }
    void totalWeight;
    await ctx.s.ensureInScope();
  }
}
