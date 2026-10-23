// Judging what happened after an action, from text and signals. Pure, unit tested.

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
  /** The browser blocked submission because a field is :invalid (native validation). */
  nativeInvalid: boolean;
  /** HTTP statuses of requests the action caused. */
  statuses: number[];
  exceptions: number;
  urlChanged: boolean;
};

export type Outcome = "crashed" | "refused" | "accepted" | "unclear";

/** Whether a form submission crashed, was refused with a visible message, or was accepted. */
export function classifyOutcome(s: Signals): { outcome: Outcome; why: string } {
  const added = newText(s.beforeText, s.afterText);
  if (s.exceptions > 0) return { outcome: "crashed", why: "an uncaught JavaScript exception was thrown" };
  const fivexx = s.statuses.find((x) => x >= 500);
  if (fivexx) return { outcome: "crashed", why: `the server answered ${fivexx}` };
  if (ERROR_SCREEN.test(added) && /server error|went wrong|unhandled|exception|traceback|cannot read/i.test(added)) return { outcome: "crashed", why: `an error screen appeared: "${firstLine(added, ERROR_SCREEN)}"` };
  if (s.nativeInvalid) return { outcome: "refused", why: "the browser's own validation blocked the form" };
  if (s.visibleErrors.length) return { outcome: "refused", why: `the page showed: "${s.visibleErrors[0]!.slice(0, 100)}"` };
  if (ERROR_WORDS.test(added)) return { outcome: "refused", why: `the page showed: "${firstLine(added, ERROR_WORDS)}"` };
  const fourxx = s.statuses.find((x) => x >= 400 && x < 500);
  if (fourxx) return { outcome: "refused", why: `the server answered ${fourxx}` };
  if (SUCCESS_WORDS.test(added)) return { outcome: "accepted", why: `the page showed: "${firstLine(added, SUCCESS_WORDS)}"` };
  if (s.statuses.some((x) => x >= 200 && x < 400)) return { outcome: "accepted", why: "the request succeeded and no error message appeared" };
  if (s.urlChanged) return { outcome: "accepted", why: "the page moved on with no error message" };
  return { outcome: "unclear", why: "nothing visible changed" };
}

function firstLine(text: string, re: RegExp): string {
  const line = text.split("\n").find((l) => re.test(l)) ?? text;
  return line.slice(0, 120);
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

/** True when a response body leaks a stack trace, file paths or database errors. */
export function leaksStackTrace(body: string): string | null {
  const m = STACK.exec(body.slice(0, 20000));
  return m ? m[0].slice(0, 120) : null;
}
