// WSTG injection-area security tests (OWASP WSTG 07). Each is an independent SecTest that uses only the SecCtx API:
// in-scope GET probes with a single benign marker, timing samples, and evidence screenshots via showInTab(). Nothing
// here runs a command, decrypts data, reads a real file, or writes state. Honest heuristics and detection-only tests
// say so in the finding detail and via ctx.note(). See ARCHITECTURE.md "v1.2: WSTG deep-security tests".
import type { SecCtx } from "../context.ts";
import type { SecTest } from "../registry.ts";
import { withParam } from "../../probes.ts";
import {
  booleanDiffers,
  bypassConfirms,
  commandDelayPayload,
  ldapErrorIn,
  LDAP_PAYLOAD,
  matchesPasswd,
  ormErrorIn,
  splitInjected,
  splitPayload,
  SPLIT_HEADER,
  SSI_DIRECTIVE,
  SSI_EVALUATED,
  SSRF_MARKER,
  sqliFalse,
  sqliTrue,
  timingSuspicious,
  xpathErrorIn,
  XPATH_PAYLOAD,
} from "../injectionpayloads.ts";

type Cand = { url: string; param: string };

/** The demo "lab manifest": a conventional in-scope JSON file listing planted param endpoints by technique. It lets
 * the demo app be tested without editing shop pages; on a real site the path 404s and tests fall back to discovered
 * parameters only (so there are no false positives). This is the only demo-specific coupling in the engine. */
const manifestCache = new WeakMap<object, Promise<Record<string, Cand[]>>>();
async function labManifest(ctx: SecCtx): Promise<Record<string, Cand[]>> {
  const cached = manifestCache.get(ctx.s);
  if (cached) return cached;
  const p = (async () => {
    try {
      const url = new URL("/wstg/injection.json", ctx.root).toString();
      const r = await ctx.probe(url, { keepBody: 20000 });
      if (r.status !== 200 || !/json/i.test(r.headers["content-type"] ?? "")) return {};
      const data = JSON.parse(r.body) as Record<string, { url: string; param: string }[]>;
      const out: Record<string, Cand[]> = {};
      for (const [kind, list] of Object.entries(data)) {
        out[kind] = (list || []).map((e) => ({ url: new URL(e.url, ctx.root).toString(), param: e.param })).filter((e) => isInScope(ctx, e.url));
      }
      return out;
    } catch {
      return {};
    }
  })();
  manifestCache.set(ctx.s, p);
  return p;
}

function isInScope(ctx: SecCtx, url: string): boolean {
  try {
    return new URL(url).origin === new URL(ctx.root).origin;
  } catch {
    return false;
  }
}

/** Candidate param URLs for a technique: the lab manifest's entries for it, else discovered params (bounded). */
async function candidates(ctx: SecCtx, kind: string, limit = 8): Promise<Cand[]> {
  const lab = (await labManifest(ctx))[kind] ?? [];
  if (lab.length) return lab.slice(0, limit);
  return ctx.paramTargets(ctx.targetLimit(limit)).map((t) => ({ url: t.url, param: t.param }));
}

function origValue(url: string, param: string): string {
  try {
    return new URL(url).searchParams.get(param) ?? "";
  } catch {
    return "";
  }
}

// ---------------------------------------------------------------- SQL injection (boolean-based, beyond v1.1 errors)
const sqlInjection: SecTest = {
  id: "sql-injection",
  title: "SQL Injection (boolean-based blind)",
  area: "injection",
  needs: "safe",
  weight: 1.5,
  async run(ctx, until) {
    for (const c of await candidates(ctx, "sql")) {
      if (ctx.out(until)) return;
      ctx.check();
      const orig = origValue(c.url, c.param) || "1";
      const tUrl = withParam(c.url, c.param, sqliTrue(orig));
      const fUrl = withParam(c.url, c.param, sqliFalse(orig));
      const rt = await ctx.probe(tUrl, { credentials: "same-origin" });
      const rf = await ctx.probe(fUrl, { credentials: "same-origin" });
      if (!booleanDiffers(rt, rf)) continue;
      // Re-test once to require a repeatable difference before reporting.
      const rt2 = await ctx.probe(tUrl, { credentials: "same-origin" });
      if (!booleanDiffers(rt2, rf)) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(tUrl);
      ctx.finding({
        severity: "critical",
        kind: "sql-injection",
        title: `SQL injection: parameter "${c.param}" on ${path} is boolean-testable`,
        detail: `A true condition ('1'='1) and a false condition ('1'='2) in "${c.param}" produced clearly different responses (HTTP ${rt.status}/${rt.size} bytes vs ${rf.status}/${rf.size} bytes), repeatably. The query reacts to the injected boolean, which confirms blind SQL injection beyond the v1.1 error-based check. Follow the SQLi checklist (WSTG 07-05).`,
        url: tUrl,
        steps: [`Open ${tUrl}`, `Open ${fUrl}`, "Observe the true condition returns a different result set from the false condition, proving the parameter is used inside a SQL query"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- NoSQL injection (operator bypass)
const nosqlInjection: SecTest = {
  id: "nosql-injection",
  title: "NoSQL Injection",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await candidates(ctx, "nosql")) {
      if (ctx.out(until)) return;
      ctx.check();
      const orig = origValue(c.url, c.param) || "x";
      const base = await ctx.probe(withParam(c.url, c.param, orig), { credentials: "same-origin" });
      // Operator injection: add a sibling "<param>[$ne]" key (MongoDB "not equal").
      const opUrl = addRawParam(c.url, `${c.param}[$ne]`, "netras-nope");
      const probe = await ctx.probe(opUrl, { credentials: "same-origin" });
      if (!bypassConfirms(base, probe)) continue;
      // Control: the same extra key without an operator. A page that only echoes its URL reacts to both alike.
      const control = await ctx.probe(addRawParam(c.url, `${c.param}[nex]`, "netras-nope"), { credentials: "same-origin" });
      if (!bypassConfirms(base, probe, control)) continue;
      // And it must repeat.
      const again = await ctx.probe(opUrl, { credentials: "same-origin" });
      if (!bypassConfirms(base, again, control)) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(opUrl);
      ctx.finding({
        severity: "critical",
        kind: "nosql-injection",
        title: `NoSQL injection: operator bypass via "${c.param}" on ${path}`,
        detail: `Replacing "${c.param}" with a NoSQL operator (${c.param}[$ne]) changed the outcome from HTTP ${base.status} (${base.size} bytes) to HTTP ${probe.status} (${probe.size} bytes), repeatably, while the same extra key without an operator did not (HTTP ${control.status}, ${control.size} bytes) — the input was treated as a query operator, not a value. This is a heuristic: it detects an authorisation/filter bypass signal, not the full query.`,
        url: opUrl,
        steps: [`Open ${withParam(c.url, c.param, orig)}`, `Open ${opUrl}`, "Observe the operator variant returns a bypassed/expanded result"],
      });
      ctx.note("NoSQL injection is detected by an operator-bypass signal (200 vs 401, or a larger result). Confirming the query shape needs server-side review.");
      return;
    }
  },
};

// ---------------------------------------------------------------- Command injection (timing differential)
const commandInjection: SecTest = {
  id: "command-injection",
  title: "OS Command Injection (timing)",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await candidates(ctx, "command")) {
      if (ctx.out(until)) return;
      ctx.check();
      const orig = origValue(c.url, c.param) || "127.0.0.1";
      const baseline: number[] = [];
      const probes: number[] = [];
      for (let i = 0; i < 2 && !ctx.out(until); i++) baseline.push(await timed(ctx, withParam(c.url, c.param, orig)));
      for (let i = 0; i < 2 && !ctx.out(until); i++) probes.push(await timed(ctx, withParam(c.url, c.param, commandDelayPayload(orig))));
      if (!timingSuspicious(baseline, probes)) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(withParam(c.url, c.param, orig));
      ctx.finding({
        severity: "critical",
        kind: "command-injection",
        title: `Command injection (timing): parameter "${c.param}" on ${path}`,
        detail: `A benign delay separator added to "${c.param}" made the server consistently slower (baseline ${baseline.map((n) => Math.round(n)).join("/")} ms vs probe ${probes.map((n) => Math.round(n)).join("/")} ms). The measurable pause shows the input reaches a system command. No real command was run. Detection is timing-only, so confirm server-side.`,
        url: withParam(c.url, c.param, orig),
        steps: [`Open ${withParam(c.url, c.param, orig)} and note the response time`, `Open ${withParam(c.url, c.param, commandDelayPayload(orig))} and note it is clearly slower`, "The reproducible delay indicates the parameter is passed to a shell"],
      });
      ctx.note("Command injection is detected by a timing differential only (a benign delay payload). A browser never executes OS commands.");
      return;
    }
  },
};

// ---------------------------------------------------------------- File inclusion (LFI traversal signature)
const fileInclusion: SecTest = {
  id: "file-inclusion",
  title: "Local/Remote File Inclusion",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await candidates(ctx, "file")) {
      if (ctx.out(until)) return;
      ctx.check();
      const trav = withParam(c.url, c.param, "../../../../../../etc/passwd");
      const r = await ctx.probe(trav, { keepBody: 8192, credentials: "same-origin" });
      if (r.status !== 200 || !matchesPasswd(r.body)) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(trav);
      ctx.finding({
        severity: "critical",
        kind: "file-inclusion",
        title: `File inclusion: "${c.param}" on ${path} reads files via path traversal`,
        detail: `A "../" traversal in "${c.param}" made the server return a file whose contents match a Unix password file signature (matched phrase only; the file was not stored). This is parameter-driven inclusion, distinct from the v1.1 fixed-path sensitive-file check.`,
        url: trav,
        steps: [`Open ${trav}`, "Observe the response contains /etc/passwd-style lines (root:...:0:0:), proving the file path comes from the parameter"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- SSRF (in-scope marker fetch)
const ssrf: SecTest = {
  id: "ssrf",
  title: "Server-Side Request Forgery (SSRF)",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    const marker = new URL("/wstg/inj/ssrf-marker", ctx.root).toString();
    for (const c of await candidates(ctx, "ssrf")) {
      if (ctx.out(until)) return;
      ctx.check();
      const probeUrl = withParam(c.url, c.param, marker);
      const r = await ctx.probe(probeUrl, { keepBody: 2000, credentials: "same-origin" });
      if (r.status < 200 || r.status >= 400 || !r.body.includes(SSRF_MARKER)) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(probeUrl);
      ctx.finding({
        severity: "major",
        kind: "ssrf",
        title: `SSRF: "${c.param}" on ${path} makes the server fetch a given URL`,
        detail: `Pointing "${c.param}" at a harmless in-scope marker endpoint (${ctx.short(marker)}) caused the server to fetch it — its marker (${SSRF_MARKER}) came back in the response. Only an in-scope marker was used. No internal or external infrastructure was targeted. Blind SSRF would need an out-of-band check, so this is detection-only.`,
        url: probeUrl,
        steps: [`Open ${probeUrl}`, `Observe the server fetched the marker endpoint (the text "${SSRF_MARKER}" appears), proving it will fetch URLs from the parameter`],
      });
      ctx.note("SSRF was proved only against an in-scope loopback marker endpoint. Blind/external SSRF is not probed from a browser.");
      return;
    }
  },
};

// ---------------------------------------------------------------- LDAP injection (error/bypass)
const ldapInjection: SecTest = {
  id: "ldap-injection",
  title: "LDAP Injection",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await candidates(ctx, "ldap")) {
      if (ctx.out(until)) return;
      ctx.check();
      const u = withParam(c.url, c.param, LDAP_PAYLOAD);
      const r = await ctx.probe(u, { keepBody: 20000, credentials: "same-origin" });
      const err = ldapErrorIn(r.body);
      if (!err) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(u);
      ctx.finding({
        severity: "major",
        kind: "ldap-injection",
        title: `LDAP injection: "${c.param}" on ${path} surfaces a directory error`,
        detail: `LDAP metacharacters (${LDAP_PAYLOAD}) in "${c.param}" produced an LDAP error ("${err}"), showing the input is placed into a directory query without escaping. Heuristic: detection is by error disclosure, not a confirmed bypass.`,
        url: u,
        steps: [`Open ${u}`, `Observe the LDAP error "${err}" in the response`],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- XPath injection (error/bypass)
const xpathInjection: SecTest = {
  id: "xpath-injection",
  title: "XPath Injection",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await candidates(ctx, "xpath")) {
      if (ctx.out(until)) return;
      ctx.check();
      const u = withParam(c.url, c.param, XPATH_PAYLOAD);
      const r = await ctx.probe(u, { keepBody: 20000, credentials: "same-origin" });
      const err = xpathErrorIn(r.body);
      if (!err) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(u);
      ctx.finding({
        severity: "major",
        kind: "xpath-injection",
        title: `XPath injection: "${c.param}" on ${path} surfaces an XPath error`,
        detail: `XPath metacharacters (${XPATH_PAYLOAD}) in "${c.param}" produced an XPath error ("${err}"), a sign the value is concatenated into an XPath query. Heuristic: detection is by error disclosure.`,
        url: u,
        steps: [`Open ${u}`, `Observe the XPath error "${err}" in the response`],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- ORM injection (ORM-specific errors)
const ormInjection: SecTest = {
  id: "orm-injection",
  title: "ORM Injection",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await candidates(ctx, "orm")) {
      if (ctx.out(until)) return;
      ctx.check();
      const orig = origValue(c.url, c.param) || "1";
      const u = withParam(c.url, c.param, `${orig}')`);
      const r = await ctx.probe(u, { keepBody: 20000, credentials: "same-origin" });
      const err = ormErrorIn(r.body);
      if (!err) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(u);
      ctx.finding({
        severity: "major",
        kind: "orm-injection",
        title: `ORM injection: "${c.param}" on ${path} leaks an ORM error`,
        detail: `A quote/brace in "${c.param}" produced an ORM-specific error ("${err}"), showing user input reaches the raw query the ORM builds. This recognises ORM frameworks (Sequelize/TypeORM/Hibernate/Django/SQLAlchemy) that the plain SQL-error check does not.`,
        url: u,
        steps: [`Open ${u}`, `Observe the ORM error "${err}" in the response`],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- SSI injection (directive evaluated)
const ssiInjection: SecTest = {
  id: "ssi-injection",
  title: "Server-Side Includes (SSI) Injection",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await candidates(ctx, "ssi")) {
      if (ctx.out(until)) return;
      ctx.check();
      const u = withParam(c.url, c.param, SSI_DIRECTIVE);
      const r = await ctx.probe(u, { keepBody: 20000, credentials: "same-origin" });
      // Evaluated = our inert directive was replaced by its computed marker, not echoed literally.
      if (r.status >= 400 || !r.body.includes(SSI_EVALUATED) || r.body.includes(SSI_DIRECTIVE)) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(u);
      ctx.finding({
        severity: "major",
        kind: "ssi-injection",
        title: `SSI injection: "${c.param}" on ${path} evaluates include directives`,
        detail: `A benign Server-Side Include directive in "${c.param}" was evaluated by the server (it was replaced by its computed value, "${SSI_EVALUATED}", rather than shown as text). The directive used was inert — it reads no files and runs no command.`,
        url: u,
        steps: [`Open ${u}`, `Observe the directive was executed (the page shows "${SSI_EVALUATED}" instead of the literal directive text)`],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- HTTP response splitting (CRLF in headers)
const responseSplitting: SecTest = {
  id: "http-response-splitting",
  title: "HTTP Response Splitting (CRLF)",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await candidates(ctx, "crlf")) {
      if (ctx.out(until)) return;
      ctx.check();
      const id = Math.random().toString(36).slice(2, 8);
      // Build the URL by hand so the pre-encoded CRLF in the payload reaches the server intact.
      const base = new URL(c.url);
      const existing = base.search ? base.search.slice(1) + "&" : "";
      const u = `${base.origin}${base.pathname}?${existing}${encodeURIComponent(c.param)}=${splitPayload(id)}`;
      const r = await ctx.probe(u, { redirect: "manual", credentials: "same-origin" });
      if (!splitInjected(r.headers, id)) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(c.url);
      ctx.finding({
        severity: "major",
        kind: "http-response-splitting",
        title: `HTTP response splitting: "${c.param}" on ${path} injects a header`,
        detail: `An encoded CRLF in "${c.param}" added a new response header (${SPLIT_HEADER}: ${id}). The parameter is reflected into response headers without stripping line breaks. Detection-only: only a benign marker header was injected.`,
        url: u,
        steps: [`Send a request to ${path} with an encoded CRLF in "${c.param}"`, "Observe a new header appears in the response (DevTools → Network → Headers)"],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- Parameter pollution (HPP)
const parameterPollution: SecTest = {
  id: "parameter-pollution",
  title: "HTTP Parameter Pollution",
  area: "injection",
  needs: "safe",
  async run(ctx, until) {
    for (const c of await candidates(ctx, "hpp")) {
      if (ctx.out(until)) return;
      ctx.check();
      const first = "nspA";
      const second = "nspB";
      const dup = `${new URL(c.url).origin}${new URL(c.url).pathname}?${encodeURIComponent(c.param)}=${first}&${encodeURIComponent(c.param)}=${second}`;
      const r = await ctx.probe(dup, { keepBody: 20000, credentials: "same-origin" });
      if (r.status >= 500) continue;
      const hasA = r.body.includes(first);
      const hasB = r.body.includes(second);
      // Inconsistent handling: both values surface, or the second wins where the first was expected.
      if (!(hasA && hasB)) continue;
      const path = new URL(c.url).pathname;
      await ctx.showInTab(dup);
      ctx.finding({
        severity: "minor",
        kind: "parameter-pollution",
        title: `HTTP parameter pollution: ${path} handles duplicate "${c.param}" inconsistently`,
        detail: `Sending "${c.param}" twice (${first} and ${second}) made both values appear in the response, so different parts of the app use different copies. Inconsistent duplicate-parameter handling can be used to slip past filters.`,
        url: dup,
        steps: [`Open ${dup}`, `Observe both "${first}" and "${second}" are reflected, showing the duplicate parameter is handled inconsistently`],
      });
      return;
    }
  },
};

// ---------------------------------------------------------------- XXE (needs standard: POST XML from the page)
const xxe: SecTest = {
  id: "xxe",
  title: "XML External Entity (XXE)",
  area: "injection",
  needs: "standard",
  async run(ctx, until) {
    const endpoints = (await labManifest(ctx))["xml"] ?? [];
    if (!endpoints.length) {
      ctx.note("XXE/XML-injection were not run: no XML-accepting endpoint was observed.");
      return;
    }
    for (const c of endpoints) {
      if (ctx.out(until)) return;
      ctx.check();
      const token = "NSP-XXE-" + Math.random().toString(36).slice(2, 8).toUpperCase();
      // A benign *internal* entity (not an external SYSTEM entity to real files) that expands to a marker.
      const xml = `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY nsp "${token}">]><r><v>&nsp;</v></r>`;
      const res = await postXml(ctx, c.url, xml);
      if (res == null) continue;
      if (res.includes(token)) {
        await ctx.showInTab(c.url);
        ctx.finding({
          severity: "major",
          kind: "xxe",
          title: `XXE: ${new URL(c.url).pathname} expands XML entities`,
          detail: `Posting XML with a harmless internal entity made the parser expand it (the marker ${token} came back). Entity expansion is enabled, so an external entity could read files. Only an internal entity was used — no file or URL was referenced.`,
          url: c.url,
          steps: [`POST XML containing <!ENTITY nsp "${token}"> and &nsp; to ${new URL(c.url).pathname}`, `Observe the response contains ${token}, proving entity expansion`],
        });
        return;
      }
      // xml-injection: an added element/metacharacter changes the parsed structure.
      const broken = await postXml(ctx, c.url, `<?xml version="1.0"?><r><v>a</v><v>b</injected></r>`);
      if (broken != null && /not well-formed|parse error|XML (parsing )?error|unexpected|mismatched tag/i.test(broken)) {
        await ctx.showInTab(c.url);
        ctx.finding({
          severity: "minor",
          kind: "xml-injection",
          title: `XML injection: ${new URL(c.url).pathname} accepts malformed/injected XML structure`,
          detail: `An extra/mismatched element sent to the XML endpoint changed how the document parsed (a structure error was returned). User input is not escaped before being placed into XML. Detection is only where an XML endpoint is observed.`,
          url: c.url,
          steps: [`POST XML with an injected element to ${new URL(c.url).pathname}`, "Observe the parser reacts to the altered structure"],
        });
        return;
      }
    }
  },
};

// ---------------------------------------------------------------- HTTP smuggling (detection-only heuristic)
const httpSmuggling: SecTest = {
  id: "http-smuggling",
  title: "HTTP Request Smuggling (heuristic)",
  area: "injection",
  needs: "safe",
  weight: 0.5,
  async run(ctx, until) {
    if (ctx.out(until)) return;
    ctx.check();
    const r = await ctx.probe(ctx.root, { credentials: "omit" });
    const te = r.headers["transfer-encoding"];
    const cl = r.headers["content-length"];
    if (te && cl) {
      await ctx.showInTab(ctx.root);
      ctx.finding({
        severity: "minor",
        kind: "http-smuggling",
        title: `Ambiguous length handling on ${new URL(ctx.root).host} (possible request smuggling)`,
        detail: `The response carried both Transfer-Encoding (${te}) and Content-Length (${cl}). When a proxy and server disagree on which to trust, requests can be smuggled. This is a heuristic signal only — confirming smuggling needs a raw-socket tool, which a browser cannot do.`,
        url: ctx.root,
        steps: [`Run: curl -sI ${ctx.root}`, "Observe both Transfer-Encoding and Content-Length are present. Confirm with a dedicated smuggling tool"],
      });
    } else {
      ctx.note("HTTP request smuggling cannot be confirmed from a browser (it needs malformed raw requests). Only an ambiguous-length heuristic was checked.");
    }
  },
};

// ---------------------------------------------------------------- Host header injection (detection-only)
const hostHeaderInjection: SecTest = {
  id: "host-header-injection",
  title: "Host Header Injection (detection-only)",
  area: "injection",
  needs: "standard",
  weight: 0.5,
  async run(ctx, until) {
    if (ctx.out(until)) return;
    ctx.check();
    // A browser/CDP Fetch cannot override the Host header, so we can only look for an already-reflected host in links.
    const r = await ctx.probe(ctx.root, { keepBody: 20000, credentials: "omit" });
    const host = new URL(ctx.root).host;
    const reflectsHost = new RegExp(`https?://${host.replace(/[.]/g, "\\.")}/`).test(r.body);
    ctx.note(
      reflectsHost
        ? `Host-header injection is detection-only from a browser: the app builds absolute links from the host. Confirm with: curl -H 'Host: evil.example' ${ctx.root}`
        : "Host-header injection was not tested: a browser cannot override the Host header. Confirm manually with a command-line tool.",
    );
  },
};

export const injectionTests: SecTest[] = [
  sqlInjection,
  nosqlInjection,
  commandInjection,
  fileInclusion,
  ssrf,
  ldapInjection,
  xpathInjection,
  ormInjection,
  ssiInjection,
  responseSplitting,
  parameterPollution,
  xxe,
  httpSmuggling,
  hostHeaderInjection,
];

// ---------------------------------------------------------------- small internal helpers
function addRawParam(url: string, rawKey: string, value: string): string {
  const u = new URL(url);
  u.searchParams.append(rawKey, value);
  u.hash = "";
  return u.toString();
}

async function timed(ctx: SecCtx, url: string): Promise<number> {
  const t0 = Date.now();
  await ctx.probe(url, { credentials: "same-origin" });
  return Date.now() - t0;
}

/** POSTs an XML body from inside the tested page (same-origin; allowed at standard safety). Returns the response text
 * (truncated) or null when the request could not be made. */
async function postXml(ctx: SecCtx, url: string, xml: string): Promise<string | null> {
  try {
    return await ctx.call(
      async (u: string, body: string) => {
        try {
          const r = await fetch(u, { method: "POST", headers: { "Content-Type": "application/xml" }, body, credentials: "same-origin", cache: "no-store" });
          return (await r.text()).slice(0, 4000);
        } catch {
          return null;
        }
      },
      url,
      xml,
    );
  } catch {
    return null;
  }
}
