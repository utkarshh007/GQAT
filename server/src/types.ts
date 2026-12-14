// Shared types and request validation for the Netras service.
// The TypeScript shapes mirror ARCHITECTURE.md ("Shared types"); extension/src/shared/types.ts is the
// source of truth. Every request field is validated here with zod before it reaches the brain.
import { z } from "zod";

export const MODES = ["explore", "functional", "ui", "monkey", "api", "audit", "security"] as const;
/** The 16 site checks (CheckId) and the extra finding categories, as in ARCHITECTURE.md (v1.1). */
export const CATEGORIES = [
  "https-headers",
  "general-headers",
  "favicon",
  "page-titles",
  "broken-links",
  "buttons",
  "robots",
  "icons",
  "logo",
  "policies",
  "cookie-banner",
  "header-footer",
  "responsive",
  "browsers",
  "input-validation",
  "vapt",
  "stability",
  "accessibility",
  "layout",
  "api",
  "ai-review",
  // The WSTG deep-security areas (v1.2), which all roll up under "vapt" in the 16-check summary. Without them the
  // service refused the report of any run that found a security issue in one of these areas.
  "injection",
  "client-side",
  "session",
  "authn",
  "authz",
  "logic",
  "crypto",
  "error-handling",
] as const;
export const SEVERITIES = ["critical", "major", "minor", "info"] as const;
export const SAFETY_LEVELS = ["safe", "standard", "full"] as const;

export type Mode = (typeof MODES)[number];
export type Category = (typeof CATEGORIES)[number];
export type Severity = (typeof SEVERITIES)[number];
export type SafetyLevel = (typeof SAFETY_LEVELS)[number];

const str = (max: number) => z.string().max(max, `must be at most ${max} characters`);
const id = str(200).min(1, "must not be empty");
const finite = z.number().finite();

export const ModeSchema = z.enum(MODES);
export const CategorySchema = z.enum(CATEGORIES);
export const SeveritySchema = z.enum(SEVERITIES);
export const SafetyLevelSchema = z.enum(SAFETY_LEVELS);

export const RunIdSchema = z
  .string()
  .min(1, "must not be empty")
  .max(100, "must be at most 100 characters")
  .regex(/^[A-Za-z0-9._:-]+$/, "may only contain letters, digits, '.', '_', ':' and '-'");

export const ControlSchema = z.strictObject({
  id,
  role: str(100),
  text: str(1000),
  tag: str(50),
  href: str(4096).optional(),
  inputType: str(50).optional(),
  risky: z.boolean(),
  box: z.strictObject({ x: finite, y: finite, w: finite.min(0), h: finite.min(0) }),
});

export const FormFieldSchema = z.strictObject({
  id,
  label: str(500),
  type: str(50),
  required: z.boolean(),
});

export const FormSchema = z.strictObject({
  id,
  fields: z.array(FormFieldSchema).max(200, "at most 200 fields per form"),
});

export const PageDigestSchema = z.strictObject({
  url: z
    .string()
    .max(4096, "must be at most 4096 characters")
    .refine((u) => {
      try {
        const p = new URL(u).protocol;
        return p === "http:" || p === "https:";
      } catch {
        return false;
      }
    }, "must be an absolute http(s) URL"),
  title: str(1000),
  text: str(4000),
  controls: z.array(ControlSchema).max(120, "at most 120 controls"),
  forms: z.array(FormSchema).max(50, "at most 50 forms"),
  errors: z.array(str(2000)).max(100, "at most 100 errors"),
});

export const ActionSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("click"), target: id }),
  z.strictObject({ kind: z.literal("type"), target: id, text: str(10000) }),
  z.strictObject({ kind: z.literal("select"), target: id, value: str(1000) }),
  z.strictObject({ kind: z.literal("navigate"), url: str(4096).min(1) }),
  z.strictObject({ kind: z.literal("key"), key: str(50).min(1) }),
  z.strictObject({ kind: z.literal("back") }),
  z.strictObject({ kind: z.literal("reload") }),
  z.strictObject({
    kind: z.literal("resize"),
    width: z.number().int().min(200).max(8000),
    height: z.number().int().min(200).max(8000),
  }),
  z.strictObject({ kind: z.literal("submit"), formId: id }),
  z.strictObject({ kind: z.literal("done") }),
]);

// One past action (ARCHITECTURE.md: ActionSummary). `action` is a short description such as "click c4 “Pricing”"
// (the documented shape); a full Action object, or the whole entry as a plain string, are accepted too. Unknown keys
// on the object are dropped rather than rejected.
export const ActionSummarySchema = z.union([
  str(1000),
  z.object({
    action: z.union([str(1000), ActionSchema]).optional(),
    url: str(4096).optional(),
    outcome: str(1000).optional(),
    result: str(1000).optional(),
    at: str(64).optional(),
  }),
]);

export const DecideRequestSchema = z.strictObject({
  runId: RunIdSchema,
  mode: ModeSchema,
  goal: str(2000),
  page: PageDigestSchema,
  history: z.array(ActionSummarySchema).max(20, "at most 20 entries (send the last 20)"),
  budget: z.strictObject({ secondsLeft: finite.min(0) }),
  // Optional additions (not yet in ARCHITECTURE.md): the run's safety level and scope. Defaults:
  // "safe", and the current page's origin.
  safety: SafetyLevelSchema.optional(),
  scope: z.array(str(2048)).max(50).optional(),
});

const MAX_SCREENSHOT_B64 = 1_900_000; // ~1.4 MB of JPEG; the whole body is capped separately.

export const JudgeRequestSchema = z.strictObject({
  runId: RunIdSchema,
  page: PageDigestSchema,
  screenshot: z
    .string()
    .max(MAX_SCREENSHOT_B64, "screenshot is too large")
    .optional(),
  expectation: str(2000).optional(),
});

export const FindingSchema = z.strictObject({
  id,
  mode: ModeSchema,
  severity: SeveritySchema,
  kind: str(100),
  title: str(500),
  detail: str(8000),
  url: str(4096),
  at: str(64),
  steps: z.array(str(1000)).max(100),
  screenshot: z.string().max(MAX_SCREENSHOT_B64).optional(),
  // v1.1: plain-language explanation from the extension's knowledge base.
  category: CategorySchema.optional(),
  explanation: str(4000).optional(),
  impact: str(4000).optional(),
  remediation: str(4000).optional(),
  references: z.array(str(500)).max(10, "at most 10 references").optional(),
});

export const StatsSchema = z
  .record(str(64), z.union([finite, str(500), z.boolean()]))
  .refine((r) => Object.keys(r).length <= 100, "at most 100 stats");

export const ReportRequestSchema = z.strictObject({
  runId: RunIdSchema,
  findings: z.array(FindingSchema).max(200, "at most 200 findings"),
  stats: StatsSchema,
});

export const JudgeIssueSchema = z.strictObject({
  severity: SeveritySchema,
  title: str(300).min(1),
  detail: str(4000),
});

export type Control = z.infer<typeof ControlSchema>;
export type PageDigest = z.infer<typeof PageDigestSchema>;
export type Action = z.infer<typeof ActionSchema>;
export type ActionSummary = z.infer<typeof ActionSummarySchema>;
export type Finding = z.infer<typeof FindingSchema>;
export type DecideRequest = z.infer<typeof DecideRequestSchema>;
export type JudgeRequest = z.infer<typeof JudgeRequestSchema>;
export type ReportRequest = z.infer<typeof ReportRequestSchema>;
export type JudgeIssue = z.infer<typeof JudgeIssueSchema>;

export type DecideResponse = { action: Action; reason: string };
export type JudgeResponse = { issues: JudgeIssue[] };
export type ReportResponse = { summary: string };

/** Turns zod issues into one readable 400 message, e.g. "page.controls[3].risky: expected boolean". */
export function formatZodError(err: z.ZodError, max = 5): string {
  const parts = err.issues.slice(0, max).map((issue) => {
    const path = issue.path.reduce<string>((acc, seg) => {
      if (typeof seg === "number") return `${acc}[${seg}]`;
      return acc ? `${acc}.${String(seg)}` : String(seg);
    }, "");
    return `${path || "body"}: ${issue.message}`;
  });
  const more = err.issues.length > max ? ` (and ${err.issues.length - max} more)` : "";
  return `invalid request: ${parts.join("; ")}${more}`;
}

/** Accepts raw base64 or a data URL; returns raw base64 of a JPEG, or an error message. */
export function normaliseScreenshot(input: string): { ok: true; base64: string; width?: number } | { ok: false; error: string } {
  let b64 = input.trim();
  const m = /^data:image\/jpe?g;base64,/i.exec(b64);
  if (m) b64 = b64.slice(m[0].length);
  if (b64.length === 0 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    return { ok: false, error: "screenshot: must be base64-encoded JPEG data" };
  }
  const buf = Buffer.from(b64, "base64");
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8 || buf[2] !== 0xff) {
    return { ok: false, error: "screenshot: must be a JPEG image" };
  }
  const width = jpegWidth(buf);
  if (width !== undefined && width > 1280) {
    return { ok: false, error: `screenshot: must be at most 1280px wide (got ${width}px)` };
  }
  return { ok: true, base64: b64, width };
}

/** Reads the width from a JPEG's SOF marker; undefined if it cannot be found. */
export function jpegWidth(buf: Buffer): number | undefined {
  let i = 2;
  while (i + 9 < buf.length) {
    if (buf[i] !== 0xff) {
      i++;
      continue;
    }
    const marker = buf[i + 1]!;
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0xff) {
      i += marker === 0xff ? 1 : 2;
      continue;
    }
    const len = buf.readUInt16BE(i + 2);
    const isSof = marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
    if (isSof) return buf.readUInt16BE(i + 7);
    if (marker === 0xda) return undefined; // start of scan without a frame header
    i += 2 + len;
  }
  return undefined;
}
