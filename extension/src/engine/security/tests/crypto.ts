// WSTG crypto / transport-area security tests (OWASP WSTG 09). Passive and detection-only: they read TLS details CDP
// already captured, snapshot a page's forms, or send one in-scope GET and compare. No real cryptography is performed.
// See ARCHITECTURE.md "v1.2: WSTG deep-security tests".
import type { SecCtx } from "../context.ts";
import type { SecTest } from "../registry.ts";
import { withParam } from "../../probes.ts";
import { looksLikeCbcBlob, paddingOracleConfirms, tamperBase64, weakProtocol } from "../cryptohelpers.ts";

type LabPage = { url: string; param?: string };

/** The demo lab manifest for crypto (conventional in-scope JSON). On a real site it 404s and the passive tests still
 * run from captured TLS details; see injection.ts for the rationale. */
const manifestCache = new WeakMap<object, Promise<Record<string, LabPage[]>>>();
async function labManifest(ctx: SecCtx): Promise<Record<string, LabPage[]>> {
  const cached = manifestCache.get(ctx.s);
  if (cached) return cached;
  const p = (async () => {
    try {
      const url = new URL("/wstg/crypto.json", ctx.root).toString();
      const r = await ctx.probe(url, { keepBody: 20000 });
      if (r.status !== 200 || !/json/i.test(r.headers["content-type"] ?? "")) return {};
      const data = JSON.parse(r.body) as Record<string, LabPage[]>;
      const out: Record<string, LabPage[]> = {};
      const origin = new URL(ctx.root).origin;
      for (const [kind, list] of Object.entries(data)) {
        out[kind] = (list || []).map((e) => ({ url: new URL(e.url, ctx.root).toString(), param: e.param })).filter((e) => safeOrigin(e.url, origin));
      }
      return out;
    } catch {
      return {};
    }
  })();
  manifestCache.set(ctx.s, p);
  return p;
}
function safeOrigin(url: string, origin: string): boolean {
  try {
    return new URL(url).origin === origin;
  } catch {
    return false;
  }
}

const CREDENTIAL_FIELD = /pass(word)?|passwd|pwd|credit|card(num(ber)?)?|cardno|cvv|cvc/i;
const CHANNEL_FIELD = /session|sid|token|auth|jwt|bearer|ssn|iban/i;
function isCleartextHttp(action: string, pageUrl: string): boolean {
  const httpNonLocal = (u: string) => /^http:\/\//i.test(u) && !/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i.test(u);
  return httpNonLocal(action) || httpNonLocal(pageUrl);
}

// ---------------------------------------------------------------- weak cipher / protocol (passive)
const weakCipher: SecTest = {
  id: "weak-cipher",
  title: "Weak SSL/TLS Cipher or Protocol",
  area: "crypto",
  needs: "safe",
  weight: 0.5,
  async run(ctx, until) {
    let found = false;
    for (const doc of ctx.s.docs.values()) {
      if (ctx.out(until)) break;
      const reason = weakProtocol(doc.security?.protocol);
      if (!reason) continue;
      if (ctx.s.hasFindingOf("weak-cipher", doc.url) || ctx.s.hasFindingOf("weak-tls", doc.url)) continue;
      await ctx.showInTab(doc.url);
      ctx.finding({
        severity: "major",
        kind: "weak-cipher",
        title: `Weak transport protocol on ${new URL(doc.url).host}`,
        detail: `${reason}. A browser can read the protocol but not the full cipher suite, so this focuses on protocol strength. Full cipher enumeration needs a TLS scanner (e.g. testssl.sh). This complements, and does not duplicate, the v1.1 weak-TLS check.`,
        url: doc.url,
        steps: [`Open ${doc.url}`, "Inspect the connection security (DevTools → Security) and confirm the TLS version", "Run a TLS scanner such as testssl.sh to enumerate the cipher suites"],
      });
      found = true;
      break;
    }
    if (!found) ctx.note("Weak-cipher check is protocol-based and passive (a browser exposes the TLS version, not the cipher list). No weak protocol was observed.");
  },
};

// ---------------------------------------------------------------- cleartext credential submission
const cleartextSubmission: SecTest = {
  id: "cleartext-submission",
  title: "Cleartext Submission of Credentials",
  area: "crypto",
  needs: "safe",
  async run(ctx, until) {
    const pages = (await labManifest(ctx))["cleartext-submission"] ?? [];
    for (const page of pages) {
      if (ctx.out(until)) return;
      ctx.check();
      if (!(await ctx.showInTab(page.url))) continue;
      const snap = await ctx.snapshot();
      if (!snap) continue;
      for (const f of snap.forms) {
        const credential = f.hasPassword || f.names.some((n) => CREDENTIAL_FIELD.test(n));
        if (!credential || !isCleartextHttp(f.action, snap.url)) continue;
        if (ctx.s.hasFindingOf("cleartext-submission", snap.url)) break;
        ctx.finding({
          severity: "major",
          kind: "cleartext-submission",
          title: `Cleartext credential submission on ${ctx.short(snap.url)}`,
          detail: `The form "${f.label || "login"}" collects credentials (${f.hasPassword ? "a password field" : "a card/credential field"}) but submits them to an unencrypted address (${f.action}). Credentials travel in the clear and can be read on the network. This is specifically the credential case, complementing the v1.1 insecure-form-action check.`,
          url: snap.url,
          steps: [`Open ${snap.url}`, `Inspect the form "${f.label || "login"}" in DevTools → Elements`, `Observe its action is ${f.action} (plain HTTP) while it carries credential fields`],
        });
        return;
      }
    }
  },
};

// ---------------------------------------------------------------- cleartext channel (session/token/PII over HTTP)
const cleartextChannel: SecTest = {
  id: "cleartext-channel",
  title: "Sensitive Data over an Unencrypted Channel",
  area: "crypto",
  needs: "safe",
  async run(ctx, until) {
    const pages = (await labManifest(ctx))["cleartext-channel"] ?? [];
    for (const page of pages) {
      if (ctx.out(until)) return;
      ctx.check();
      if (!(await ctx.showInTab(page.url))) continue;
      const snap = await ctx.snapshot();
      if (!snap) continue;
      for (const f of snap.forms) {
        const channelField = [...f.names, ...f.hiddenNames].find((n) => CHANNEL_FIELD.test(n));
        if (!channelField || !isCleartextHttp(f.action, snap.url)) continue;
        if (ctx.s.hasFindingOf("cleartext-channel", snap.url)) break;
        ctx.finding({
          severity: "major",
          kind: "cleartext-channel",
          title: `Session/sensitive data sent over an unencrypted channel on ${ctx.short(snap.url)}`,
          detail: `A "${channelField}" value is transmitted by the form "${f.label || "form"}" over plain HTTP (${f.action}). Session identifiers and tokens sent unencrypted can be read in transit and replayed. Distinct from the v1.1 sensitive-data-in-URL check (this is data in transit, not in the address bar).`,
          url: snap.url,
          steps: [`Open ${snap.url}`, `Inspect the form "${f.label || "form"}" in DevTools → Elements`, `Observe a "${channelField}" field submitted to ${f.action} over plain HTTP`],
        });
        return;
      }
    }
  },
};

// ---------------------------------------------------------------- padding oracle (detection-only heuristic)
const paddingOracle: SecTest = {
  id: "padding-oracle",
  title: "Padding Oracle (detection-only)",
  area: "crypto",
  needs: "safe",
  async run(ctx, until) {
    const targets = (await labManifest(ctx))["padding-oracle"] ?? [];
    for (const t of targets) {
      if (ctx.out(until) || !t.param) return;
      ctx.check();
      let blob: string;
      try {
        blob = new URL(t.url).searchParams.get(t.param) ?? "";
      } catch {
        continue;
      }
      if (!looksLikeCbcBlob(blob)) continue;
      const valid = await ctx.probe(t.url, { keepBody: 4000, credentials: "same-origin" });
      const tamperedUrl = withParam(t.url, t.param, tamperBase64(blob));
      const tampered = await ctx.probe(tamperedUrl, { keepBody: 4000, credentials: "same-origin" });
      if (!paddingOracleConfirms(valid, tampered)) continue;
      await ctx.showInTab(tamperedUrl);
      ctx.finding({
        severity: "major",
        kind: "padding-oracle",
        title: `Possible padding oracle in "${t.param}" on ${new URL(t.url).pathname}`,
        detail: `The "${t.param}" value looks like a CBC ciphertext (base64, block-aligned). Changing one byte turned a valid HTTP ${valid.status} response into a distinguishable HTTP ${tampered.status} response, which can act as a padding oracle. This is a conservative, detection-only heuristic — no decryption was attempted. Confirm before acting.`,
        url: tamperedUrl,
        steps: [`Open ${t.url} (valid value, accepted)`, `Open ${tamperedUrl} (one byte changed)`, "Observe the two responses differ in a way that reveals whether the padding was valid"],
      });
      ctx.note("Padding oracle is a detection-only heuristic (a CBC-looking blob plus a distinguishable error on a one-byte change). It never runs a real decryption oracle.");
      return;
    }
  },
};

export const cryptoTests: SecTest[] = [weakCipher, cleartextSubmission, cleartextChannel, paddingOracle];
