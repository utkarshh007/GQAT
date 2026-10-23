// e2e expectations for the authorization WSTG demo defects (demo-app/wstg/authz.mjs). One matcher per planted defect,
// matching on kind plus a distinctive route/text fragment. Traps (150: ginvoice, 151: gadmin, 152: gview) are listed
// in authz.md and must NOT match. idor and privilege-escalation need the member test account configured in the e2e
// (they sign in through the lab login); all five kinds are reachable at the default e2e config (standard safety).
import type { Defect } from "../defects.ts";

const t = (f: { title: string; detail: string; url: string }) => `${f.title} ${f.detail} ${f.url}`;

export const authzDefects: Defect[] = [
  { id: 153, name: "IDOR on another user's invoice (/wstg/authz/invoice)", match: (f) => f.kind === "idor" && /\/wstg\/authz\/invoice|IDOR/i.test(t(f)) },
  { id: 154, name: "Privilege escalation to admin (/wstg/authz/admin)", match: (f) => f.kind === "privilege-escalation" && /\/wstg\/authz\/admin|privilege escalation/i.test(t(f)) },
  { id: 155, name: "Authorization bypass via client role (/wstg/authz/report)", match: (f) => f.kind === "authz-bypass" && /\/wstg\/authz\/report|authorization bypass/i.test(t(f)) },
  { id: 156, name: "Directory traversal in view param (/wstg/authz/view)", match: (f) => f.kind === "directory-traversal" && /\/wstg\/authz\/view|traversal/i.test(t(f)) },
  { id: 157, name: "OAuth misconfiguration (/wstg/authz/connect)", match: (f) => f.kind === "oauth-misconfig" && /\/wstg\/authz\/connect|OAuth/i.test(t(f)) },
];
