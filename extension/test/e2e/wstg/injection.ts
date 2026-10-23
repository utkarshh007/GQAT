// e2e expectations for the injection-area WSTG demo defects (demo-app/wstg/injection.mjs). One matcher per planted
// defect, matching on kind plus a distinctive route/text fragment. Traps are listed in injection.md and must NOT match.
import type { Defect } from "../defects.ts";

const t = (f: { title: string; detail: string; url: string }) => `${f.title} ${f.detail} ${f.url}`;

export const injectionDefects: Defect[] = [
  { id: 40, name: "Boolean-based SQL injection (/wstg/inj/items?id=)", match: (f) => f.kind === "sql-injection" && /\/wstg\/inj\/items|"id"/.test(t(f)) },
  { id: 41, name: "NoSQL operator injection (/wstg/inj/account?user=)", match: (f) => f.kind === "nosql-injection" && /\/wstg\/inj\/account|"user"/.test(t(f)) },
  { id: 42, name: "Command injection by timing (/wstg/inj/ping?host=)", match: (f) => f.kind === "command-injection" && /\/wstg\/inj\/ping|"host"/.test(t(f)) },
  { id: 43, name: "File inclusion via traversal (/wstg/inj/download?file=)", match: (f) => f.kind === "file-inclusion" && /\/wstg\/inj\/download|"file"/.test(t(f)) },
  { id: 44, name: "SSRF via in-scope marker (/wstg/inj/fetch?url=)", match: (f) => f.kind === "ssrf" && /\/wstg\/inj\/fetch|SSRF/.test(t(f)) },
  { id: 45, name: "LDAP injection error (/wstg/inj/dir?user=)", match: (f) => f.kind === "ldap-injection" && /\/wstg\/inj\/dir|LDAP/.test(t(f)) },
  { id: 46, name: "XPath injection error (/wstg/inj/xpath?q=)", match: (f) => f.kind === "xpath-injection" && /\/wstg\/inj\/xpath|XPath/.test(t(f)) },
  { id: 47, name: "ORM injection error (/wstg/inj/orm?sort=)", match: (f) => f.kind === "orm-injection" && /\/wstg\/inj\/orm|ORM/.test(t(f)) },
  { id: 48, name: "SSI injection evaluated (/wstg/inj/ssi?name=)", match: (f) => f.kind === "ssi-injection" && /\/wstg\/inj\/ssi|SSI/.test(t(f)) },
  { id: 49, name: "HTTP response splitting (/wstg/inj/setlang?lang=)", match: (f) => f.kind === "http-response-splitting" && /\/wstg\/inj\/setlang|splitting/.test(t(f)) },
  { id: 50, name: "HTTP parameter pollution (/wstg/inj/hpp?color=)", match: (f) => f.kind === "parameter-pollution" && /\/wstg\/inj\/hpp|pollution/.test(t(f)) },
  { id: 51, name: "XXE internal-entity expansion (/wstg/inj/xml)", match: (f) => f.kind === "xxe" && /\/wstg\/inj\/xml|XXE/.test(t(f)) },
];
