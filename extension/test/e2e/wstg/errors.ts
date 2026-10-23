// e2e expectations for the error-handling-area WSTG demo defects (demo-app/wstg/errors.mjs). Traps (clean) are listed
// in errors.md and must NOT match.
import type { Defect } from "../defects.ts";

const t = (f: { title: string; detail: string; url: string }) => `${f.title} ${f.detail} ${f.url}`;

export const errorsDefects: Defect[] = [
  { id: 90, name: "Error-code disclosure: Werkzeug debug page (/wstg/errors/debug)", match: (f) => f.kind === "error-code-disclosure" && /\/wstg\/errors\/debug|Werkzeug/i.test(t(f)) },
  { id: 91, name: "Verbose error: stack trace and path (/wstg/errors/trace)", match: (f) => f.kind === "verbose-error" && /\/wstg\/errors\/trace|stack trace/i.test(t(f)) },
];
