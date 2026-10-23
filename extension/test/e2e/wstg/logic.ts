// e2e expectations for the business-logic WSTG demo defects (demo-app/wstg/logic.mjs). One matcher per planted defect,
// matching on kind plus a distinctive route/text fragment. Traps (170: gcartadd, 171: glookup, 172: gconfirm) are
// listed in logic.md and must NOT match. The nine kinds below are reachable at the default e2e config (standard
// safety). race-condition (defect 182) is NOT listed here: it needs the "full" safety level and so is not reached by
// the default e2e — it is documented in logic.md instead.
import type { Defect } from "../defects.ts";

const t = (f: { title: string; detail: string; url: string }) => `${f.title} ${f.detail} ${f.url}`;

export const logicDefects: Defect[] = [
  { id: 173, name: "Business-logic validation: negative quantity (/wstg/logic/cartadd)", match: (f) => f.kind === "business-logic-validation" && /\/wstg\/logic\/cartadd|negative quantity/i.test(t(f)) },
  { id: 174, name: "Client-enforced price tampered (/wstg/logic/apply-price)", match: (f) => f.kind === "request-forgery-logic" && /\/wstg\/logic\/apply-price|the browser sets the price/i.test(t(f)) },
  { id: 175, name: "Missing integrity checks (/wstg/logic/basket)", match: (f) => f.kind === "integrity-check-missing" && /\/wstg\/logic\/basket|integrity/i.test(t(f)) },
  { id: 176, name: "Timing side-channel (/wstg/logic/authcheck)", match: (f) => f.kind === "timing-leak" && /\/wstg\/logic\/authcheck|timing/i.test(t(f)) },
  { id: 177, name: "No rate limiting (/wstg/logic/lookup)", match: (f) => f.kind === "rate-limit-missing" && /\/wstg\/logic\/lookup|rate limit/i.test(t(f)) },
  { id: 178, name: "Workflow bypass to final step (/wstg/logic/confirm)", match: (f) => f.kind === "workflow-bypass" && /\/wstg\/logic\/confirm|workflow bypass/i.test(t(f)) },
  { id: 179, name: "No defenses against misuse (/wstg/logic/misuse)", match: (f) => f.kind === "app-misuse-defense" && /\/wstg\/logic\/misuse|misuse/i.test(t(f)) },
  { id: 180, name: "Unexpected file type accepted (/wstg/logic/upload)", match: (f) => f.kind === "unexpected-file-type-upload" && /\/wstg\/logic\/upload|unexpected file type/i.test(t(f)) },
  { id: 181, name: "Dangerous file type accepted (/wstg/logic/upload)", match: (f) => f.kind === "malicious-file-upload" && /\/wstg\/logic\/upload|dangerous file type/i.test(t(f)) },
];
