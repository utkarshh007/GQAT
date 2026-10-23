// e2e expectations for the session-management WSTG demo defects (demo-app/wstg/session.mjs). One matcher per planted
// defect, matching on kind plus a distinctive route/text fragment. Traps (the g/* "good" flows, short session, strong
// id and ref-only link) are listed in session.md and must NOT match any matcher here.
import type { Defect } from "../defects.ts";

const t = (f: { title: string; detail: string; url: string }) => `${f.title} ${f.detail} ${f.url}`;

export const sessionDefects: Defect[] = [
  { id: 120, name: "Session fixation (/wstg/sess/login)", match: (f) => f.kind === "session-fixation" && /\/wstg\/sess\/login\b|fixation/i.test(t(f)) },
  { id: 121, name: "Session id not rotated at login (/wstg/sess/login)", match: (f) => f.kind === "session-not-rotated" && /\/wstg\/sess\/login\b|not rotated/i.test(t(f)) },
  { id: 122, name: "Session not invalidated at logout (/wstg/sess/account)", match: (f) => f.kind === "session-not-invalidated-logout" && /\/wstg\/sess\/account|invalidated/i.test(t(f)) },
  { id: 123, name: "No session timeout (sessionid, 400-day cookie)", match: (f) => f.kind === "no-session-timeout" && /sessionid|\/wstg\/sess\/timeout/i.test(t(f)) },
  { id: 124, name: "Exposed session id in a URL (/wstg/sess/exposed)", match: (f) => f.kind === "exposed-session-id" && /jsessionid|\/wstg\/sess\/exposed/i.test(t(f)) },
  { id: 125, name: "Weak session id (/wstg/sess/weak, wsid)", match: (f) => f.kind === "weak-session-id" && /\bwsid\b/i.test(t(f)) },
  { id: 126, name: "Session puzzling (/wstg/sess/puzzle-area)", match: (f) => f.kind === "session-puzzling" && /\/wstg\/sess\/puzzle|puzzling/i.test(t(f)) },
];
