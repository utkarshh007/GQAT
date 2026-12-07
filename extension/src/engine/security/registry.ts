// The security-test registry: the WSTG deep-security checks are written as independent SecTest modules under
// security/tests/ and collected here. The `security` mode runs them (grouped by area, time-sliced, filtered by
// safety level) after its built-in v1.1 VAPT checks. Adding a test means adding a SecTest to one area file; no
// other file changes. See ARCHITECTURE.md "v1.2: WSTG deep-security tests".
import type { SafetyLevel } from "../../shared/types.ts";
import type { SecCtx } from "./context.ts";

/** The OWASP WSTG families we group findings and time budget by (each maps 1:1 to a Finding Category). */
export type SecArea = "injection" | "client-side" | "session" | "authn" | "authz" | "logic" | "crypto" | "error-handling";

export const SEC_AREAS: SecArea[] = ["injection", "client-side", "session", "authn", "authz", "logic", "crypto", "error-handling"];

export type SecTest = {
  /** Stable id, e.g. "ssrf". */
  id: string;
  /** The WSTG test name shown in logs, e.g. "Server-Side Request Forgery (SSRF)". */
  title: string;
  area: SecArea;
  /** Minimum safety level. "safe" = passive reads and harmless GET markers; "standard" = adds submits/TRACE; "full" = adds write-method probes. */
  needs: SafetyLevel;
  /** Relative share of its area's time budget (default 1). */
  weight?: number;
  /** Time it needs at the least (e.g. real sign-ins through a form); taken from later tests when its share is smaller. */
  minMs?: number;
  run(ctx: SecCtx, until: number): Promise<void>;
};

const RANK: Record<SafetyLevel, number> = { safe: 0, standard: 1, full: 2 };

/** True when the run's safety level is at or above the level a test needs. */
export function allowedAt(need: SafetyLevel, level: SafetyLevel): boolean {
  return RANK[level] >= RANK[need];
}
