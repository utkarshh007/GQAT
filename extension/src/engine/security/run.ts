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

/**
 * How long this area may run: its share of the time left, weighted by the tests it holds, so an area of ten tests is
 * not given the same slot as an area of two. `restWeight` is this area's weight plus every area after it, so time an
 * earlier area did not use flows forward instead of being lost.
 */
export function areaWindow(left: number, weight: number, restWeight: number): number {
  return restWeight > 0 ? (left * weight) / restWeight : left;
}

/**
 * A test's window inside its own area: its weighted share of what is left in the area (`rest` is this test and the
 * ones after it), at least 1.2 s, and never more than the area has left. A test with `minMs` (one that signs in
 * through the form several times) is raised to that figure by taking time from the tests after it IN THE SAME AREA.
 * The area's end is the hard cap: an earlier version let a slow login borrow against the whole run's deadline, which
 * starved every later area (WSTG recall fell from 42/57 to 16/57 on the demo lab).
 */
export function testWindow(areaLeft: number, t: Pick<SecTest, "weight" | "minMs">, rest: Pick<SecTest, "weight">[]): number {
  const share = (areaLeft * (t.weight ?? 1)) / rest.reduce((a, x) => a + (x.weight ?? 1), 0);
  return Math.max(1200, Math.min(Math.max(share, t.minMs ?? 0), areaLeft));
}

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
    const restWeight = areas.slice(i).reduce((a, x) => a + byArea.get(x)!.reduce((s, t) => s + (t.weight ?? 1), 0), 0);
    const areaEnd = Math.min(deadline, Date.now() + areaWindow(left, tests.reduce((a, t) => a + (t.weight ?? 1), 0), restWeight));
    for (let j = 0; j < tests.length; j++) {
      const t = tests[j]!;
      ctx.check();
      const areaLeft = areaEnd - Date.now();
      if (areaLeft < 1200) break;
      const until = Date.now() + testWindow(areaLeft, t, tests.slice(j));
      try {
        ctx.s.trail = [];
        await t.run(ctx, Math.min(until, deadline));
      } catch (e) {
        if (e instanceof StopError || ctx.s.stoppedFlag) throw e;
        ctx.s.say(`Security test "${t.title}" hit a problem and moved on: ${(e as Error).message}`);
      }
    }
    await ctx.s.ensureInScope();
  }
}
