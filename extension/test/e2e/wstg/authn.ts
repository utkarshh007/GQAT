// e2e expectations for the authentication WSTG demo defects (demo-app/wstg/authn.mjs). One matcher per planted defect,
// matching on kind plus a distinctive route/text fragment. Traps (130–133: hardsignin, glockcheck, guarded, grecover)
// are listed in authn.md and must NOT match. All ten kinds are reachable at the default e2e config (standard safety,
// one member test account).
import type { Defect } from "../defects.ts";

const t = (f: { title: string; detail: string; url: string }) => `${f.title} ${f.detail} ${f.url}`;

export const authnDefects: Defect[] = [
  { id: 134, name: "Default credentials accepted (/wstg/authn/signin)", match: (f) => f.kind === "default-credentials" && /\/wstg\/authn\/signin|default credential/i.test(t(f)) },
  { id: 135, name: "No account lockout (/wstg/authn/lockcheck)", match: (f) => f.kind === "weak-lockout" && /\/wstg\/authn\/lockcheck|lockout/i.test(t(f)) },
  { id: 136, name: "Auth schema bypass via forced browsing (/wstg/authn/private)", match: (f) => f.kind === "auth-schema-bypass" && /\/wstg\/authn\/private|bypass/i.test(t(f)) },
  { id: 137, name: "Username enumeration (/wstg/authn/recover)", match: (f) => f.kind === "username-enumeration" && /\/wstg\/authn\/recover|enumeration/i.test(t(f)) },
  { id: 138, name: "Insecure remember-me cookie (/wstg/authn/remember)", match: (f) => f.kind === "remember-password-insecure" && /remember/i.test(t(f)) },
  { id: 139, name: "Sensitive page is cacheable (/wstg/authn/statement)", match: (f) => f.kind === "browser-cache-sensitive" && /\/wstg\/authn\/statement|cacheable/i.test(t(f)) },
  { id: 140, name: "Weak password accepted (/wstg/authn/changepw)", match: (f) => f.kind === "weak-password-policy" && /\/wstg\/authn\/changepw|weak password/i.test(t(f)) },
  { id: 141, name: "Weak security questions (/wstg/authn/reset-questions)", match: (f) => f.kind === "weak-security-question" && /\/wstg\/authn\/reset-questions|security question/i.test(t(f)) },
  { id: 142, name: "Insecure password reset (/wstg/authn/forgot)", match: (f) => f.kind === "insecure-password-reset" && /\/wstg\/authn\/forgot|password reset/i.test(t(f)) },
  { id: 143, name: "Weaker alternative login channel (/wstg/authn/mobile-api)", match: (f) => f.kind === "alt-channel-weak-auth" && /\/wstg\/authn\/mobile-api|alternative login/i.test(t(f)) },
];
