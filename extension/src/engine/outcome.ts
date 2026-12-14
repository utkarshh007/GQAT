// Judging what happened after an action, from text and signals. Pure, unit tested.
import { readableBody } from "./security/errorhelpers.ts";

const ERROR_WORDS = /\b(invalid|error|errors|required|must|please (enter|provide|fill|use|check|correct)|not valid|isn't valid|is not a valid|incorrect|too (long|short|large|small|many)|failed|cannot be|can't be|missing|unable|wrong|exceeds|at most|at least|not allowed|try again)\b/i;
const SUCCESS_WORDS = /\b(thank you|thanks|success|successfully|saved|subscribed|submitted|sent|created|updated|welcome|done|confirmed|received|registered|added)\b/i;
const ERROR_SCREEN = /(internal server error|\b500\b.{0,40}error|something went wrong|unhandled (runtime )?(error|exception)|application error|uncaught (type|reference|range|syntax)?error|traceback \(most recent call last\)|stack ?trace|exception in thread|fatal error|this page isn.t working|\bnot found\b.{0,30}\b404\b|\b404\b.{0,30}not found|bad gateway|service unavailable|\[object object\]|\bNaN\b|\bundefined\b(?! (is|behaviou?r))|cannot read propert)/i;

const STACK = /(\bat [\w$.<>]+ \(?[^\s()]+:\d+:\d+\)?|Traceback \(most recent call last\)|\bat [\w.$]+\([\w]+\.java:\d+\)|node_modules[\\/]|\/usr\/(src|lib)\/|[A-Z]:\\[^\s"]+\.(js|ts|py|cs)|\b(SQLSTATE|SQL syntax|ORA-\d{5}|PG::|psycopg2|SequelizeDatabaseError|NullPointerException|System\.\w+Exception)\b)/;

/** Lines present in `after` that were not in `before`: the text an action made appear. */
export function newText(before: string, after: string): string {
  const seen = new Set(before.split(/\n+/).map((l) => l.trim()));
  return after
    .split(/\n+/)
    .map((l) => l.trim())
    .filter((l) => l && !seen.has(l))
    .join("\n");
}

export type Signals = {
  beforeText: string;
  afterText: string;
  /** Errors the page marks as such (role=alert, aria-invalid…) after the action. */
  visibleErrors: string[];
  /** The same, before the action: an error-styled element that was already there is not a reaction to it. */
  beforeErrors?: string[];
  /** The browser blocked submission because a field is :invalid (native validation). */
  nativeInvalid: boolean;
  /** HTTP statuses of requests the action caused. */
  statuses: number[];
  /**
   * Uncaught exceptions the action is answerable for: thrown by the site's own code and not already happening on
   * this page. Third-party and pre-existing exceptions are deliberately excluded by the caller — otherwise a page
   * whose analytics throws makes every submission look like a crash.
   */
  exceptions: number;
  /** The first of those exceptions, so the finding can name the evidence instead of asserting a crash. */
  exceptionText?: string;
  urlChanged: boolean;
};

export type Outcome = "crashed" | "refused" | "accepted" | "unclear";

/** Whether a form submission crashed, was refused with a visible message, or was accepted. */
export function classifyOutcome(s: Signals): { outcome: Outcome; why: string } {
  const added = newText(s.beforeText, s.afterText);
  if (s.exceptions > 0) {
    const named = s.exceptionText ? `the page's own code threw an uncaught exception: ${s.exceptionText.slice(0, 160)}` : "an uncaught JavaScript exception was thrown by the page's own code";
    return { outcome: "crashed", why: named };
  }
  const fivexx = s.statuses.find((x) => x >= 500);
  if (fivexx) return { outcome: "crashed", why: `the server answered ${fivexx}` };
  if (ERROR_SCREEN.test(added) && /server error|went wrong|unhandled|exception|traceback|cannot read/i.test(added)) return { outcome: "crashed", why: `an error screen appeared: "${firstLine(added, ERROR_SCREEN)}"` };
  if (s.nativeInvalid) return { outcome: "refused", why: "the browser's own validation blocked the form" };
  // Error styling alone is not a refusal (red badges such as "1 critical" use it too): the element must be new and read
  // like a message about the input.
  const before = new Set(s.beforeErrors ?? []);
  const errors = s.visibleErrors.filter((e) => !before.has(e) && ERROR_WORDS.test(e));
  if (errors.length) return { outcome: "refused", why: `the page showed: "${errors[0]!.slice(0, 100)}"` };
  if (ERROR_WORDS.test(added)) return { outcome: "refused", why: `the page showed: "${firstLine(added, ERROR_WORDS)}"` };
  // 409 Conflict: the record already exists (often from an earlier test run). The input was fine; it isn't new.
  if (s.statuses.includes(409) && !s.statuses.some((x) => x >= 400 && x < 500 && x !== 409)) return { outcome: "unclear", why: "the server answered 409: that record already exists (for example from an earlier run)" };
  const fourxx = s.statuses.find((x) => x >= 400 && x < 500);
  if (fourxx) return { outcome: "refused", why: `the server answered ${fourxx}` };
  if (SUCCESS_WORDS.test(added)) return { outcome: "accepted", why: `the page showed: "${firstLine(added, SUCCESS_WORDS)}"` };
  if (s.statuses.some((x) => x >= 200 && x < 400)) return { outcome: "accepted", why: "the request succeeded and no error message appeared" };
  if (s.urlChanged) return { outcome: "accepted", why: "the page moved on with no error message" };
  return { outcome: "unclear", why: "nothing visible changed" };
}

/** The line holding the match, or the words around it: never unrelated text (a banner) that happens to come first. */
export function firstLine(text: string, re: RegExp): string {
  const line = (text.split("\n").find((l) => re.test(l)) ?? text).trim();
  if (line.length <= 100) return line;
  // A long line (several messages run together): the sentence around the match.
  const m = new RegExp(re.source, re.flags.replace("g", "")).exec(line);
  if (!m) return line.slice(0, 120);
  const start = Math.max(line.lastIndexOf(". ", m.index) + 2, line.lastIndexOf("\n", m.index) + 1, m.index - 60, 0);
  const stop = line.indexOf(". ", m.index);
  return line.slice(start, stop === -1 ? m.index + 80 : Math.min(stop + 1, m.index + 80)).trim();
}

/** A visible error screen (500 page, "something went wrong", raw stack trace, "[object Object]"…), or null. */
export function errorScreen(text: string): string | null {
  const t = text.slice(0, 6000);
  const m = ERROR_SCREEN.exec(t);
  if (!m) return null;
  // "undefined"/"NaN" alone are common words in docs; only count them when they stand alone as a value.
  if (/^(undefined|nan)$/i.test(m[0])) {
    const lines = t.split("\n").filter((l) => /(^|[:=]\s*|\$\s*)(undefined|NaN)\s*$/.test(l.trim()));
    if (!lines.length) return null;
    return `shows a raw "${m[0]}" value: "${lines[0]!.trim().slice(0, 100)}"`;
  }
  return `shows "${(t.split("\n").find((l) => ERROR_SCREEN.test(l)) ?? m[0]).trim().slice(0, 120)}"`;
}

/** True when a response body leaks a stack trace, file paths or database errors. An HTML page is judged on its text:
 * bundle names in its scripts ("node_modules_next_dist_…") are public asset names, not a leak. */
export function leaksStackTrace(body: string): string | null {
  const m = STACK.exec(readableBody(body));
  return m ? m[0].slice(0, 120) : null;
}
