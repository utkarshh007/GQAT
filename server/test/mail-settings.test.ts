// Outgoing email: the SMTP conversation itself (against a mock server), the settings an administrator edits in the
// portal, and the routes that read, change and test them.
import assert from "node:assert/strict";
import { createServer, type Server, type Socket } from "node:net";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { RuleBrain } from "../src/brain.ts";
import { loadConfig } from "../src/config.ts";
import { LicenceStore } from "../src/licences.ts";
import { createMailer, probe, type MailConfig, type MailResult } from "../src/mailer.ts";
import { createNotifier } from "../src/portal/notify.ts";
import { type Actor, Portal } from "../src/portal/portal.ts";
import { createApp } from "../src/server.ts";

// ---------------------------------------------------------------- a mock SMTP server

type Fake = {
  port: number;
  /** Every message the server accepted, as it arrived. */
  messages: string[];
  /** Credentials seen, so a test can check the mechanism and the values. */
  auths: { mechanism: string; user: string; pass: string }[];
  envelopes: { from: string; to: string }[];
  /** Refuse authentication, to test what the portal reports. */
  rejectAuth: boolean;
  close(): Promise<void>;
};

async function fakeSmtp(opts: { rejectAuth?: boolean; noStartTls?: boolean } = {}): Promise<Fake> {
  const state: Fake = { port: 0, messages: [], auths: [], envelopes: [], rejectAuth: !!opts.rejectAuth, close: async () => {} };
  const server: Server = createServer((socket: Socket) => {
    let buf = "";
    let data = false;
    let body = "";
    let pending: "user" | "pass" | null = null;
    let user = "";
    let from = "";
    let to = "";
    const w = (line: string) => socket.write(line + "\r\n");
    w("220 mock.smtp ESMTP ready");
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let i: number;
      while ((i = buf.indexOf("\r\n")) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 2);
        if (data) {
          if (line === ".") {
            data = false;
            state.messages.push(body);
            body = "";
            w("250 2.0.0 Ok: queued as mock");
          } else body += line + "\n";
          continue;
        }
        if (pending === "user") {
          user = Buffer.from(line, "base64").toString("utf8");
          pending = "pass";
          w("334 UGFzc3dvcmQ6");
          continue;
        }
        if (pending === "pass") {
          pending = null;
          state.auths.push({ mechanism: "login", user, pass: Buffer.from(line, "base64").toString("utf8") });
          w(state.rejectAuth ? "535 5.7.8 Authentication credentials invalid" : "235 2.7.0 Authentication successful");
          continue;
        }
        const [verb, ...rest] = line.split(" ");
        const arg = rest.join(" ");
        switch ((verb ?? "").toUpperCase()) {
          case "EHLO":
            socket.write("250-mock.smtp greets you\r\n250-AUTH PLAIN LOGIN\r\n" + (opts.noStartTls ? "" : "250-STARTTLS\r\n") + "250-SIZE 10240000\r\n250 8BITMIME\r\n");
            break;
          case "AUTH": {
            const [mechanism, initial] = arg.split(" ");
            if ((mechanism ?? "").toUpperCase() === "LOGIN") {
              pending = "user";
              w("334 VXNlcm5hbWU6");
            } else if ((mechanism ?? "").toUpperCase() === "PLAIN") {
              const parts = Buffer.from(initial ?? "", "base64").toString("utf8").split("\0");
              state.auths.push({ mechanism: "plain", user: parts[1] ?? "", pass: parts[2] ?? "" });
              w(state.rejectAuth ? "535 5.7.8 Authentication credentials invalid" : "235 2.7.0 Authentication successful");
            } else w("504 5.5.4 Unrecognized authentication type");
            break;
          }
          case "MAIL":
            from = /<([^>]*)>/.exec(arg)?.[1] ?? "";
            w("250 2.1.0 Ok");
            break;
          case "RCPT":
            to = /<([^>]*)>/.exec(arg)?.[1] ?? "";
            state.envelopes.push({ from, to });
            w("250 2.1.5 Ok");
            break;
          case "DATA":
            data = true;
            w("354 End data with <CR><LF>.<CR><LF>");
            break;
          case "QUIT":
            w("221 2.0.0 Bye");
            socket.end();
            break;
          default:
            w("250 2.0.0 Ok");
        }
      }
    });
    socket.on("error", () => {});
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  state.port = (server.address() as AddressInfo).port;
  state.close = () => new Promise<void>((r) => server.close(() => r()));
  return state;
}

const cfgFor = (port: number, over: Partial<MailConfig> = {}): MailConfig => ({
  host: "127.0.0.1",
  port,
  security: "none",
  user: "ops@example.com",
  pass: "secret-pass",
  authMethod: "login",
  fromName: "SpiderNetra",
  fromEmail: "no-reply@example.com",
  replyTo: "",
  rejectUnauthorized: true,
  timeoutMs: 5000,
  ...over,
});

// ---------------------------------------------------------------- the SMTP conversation

test("a message is delivered with AUTH LOGIN, a correct envelope and both body parts", async () => {
  const smtp = await fakeSmtp();
  const results: MailResult[] = [];
  const mailer = createMailer(() => cfgFor(smtp.port), { record: (r) => results.push(r) });
  mailer.send({ to: "user@example.com", subject: "Hello", text: "plain body", html: "<p>html body</p>", kind: "welcome" });
  await mailer.idle();
  await smtp.close();
  assert.deepEqual(smtp.auths, [{ mechanism: "login", user: "ops@example.com", pass: "secret-pass" }]);
  assert.deepEqual(smtp.envelopes, [{ from: "no-reply@example.com", to: "user@example.com" }]);
  const msg = smtp.messages[0]!;
  assert.match(msg, /^From: SpiderNetra <no-reply@example\.com>$/m);
  assert.match(msg, /^To: <user@example\.com>$/m);
  assert.match(msg, /^Subject: Hello$/m);
  assert.match(msg, /multipart\/alternative/);
  assert.ok(msg.includes(Buffer.from("plain body").toString("base64")));
  assert.ok(msg.includes(Buffer.from("<p>html body</p>").toString("base64")));
  assert.equal(results.length, 1);
  assert.equal(results[0]!.status, "sent");
  assert.equal(results[0]!.kind, "welcome");
});

test("AUTH PLAIN is used when the configuration asks for it", async () => {
  const smtp = await fakeSmtp();
  const mailer = createMailer(cfgFor(smtp.port, { authMethod: "plain" }));
  await mailer.sendNow({ to: "user@example.com", subject: "S", text: "t", html: "<p>t</p>" });
  await smtp.close();
  assert.equal(smtp.auths[0]!.mechanism, "plain");
  assert.equal(smtp.auths[0]!.pass, "secret-pass");
});

test("authentication is skipped when the method is none", async () => {
  const smtp = await fakeSmtp();
  const mailer = createMailer(cfgFor(smtp.port, { authMethod: "none" }));
  await mailer.sendNow({ to: "user@example.com", subject: "S", text: "t", html: "<p>t</p>" });
  await smtp.close();
  assert.deepEqual(smtp.auths, []);
  assert.equal(smtp.envelopes.length, 1);
});

test("a rejected password fails the send with the server's own words, and is recorded", async () => {
  const smtp = await fakeSmtp({ rejectAuth: true });
  const results: MailResult[] = [];
  const mailer = createMailer(() => cfgFor(smtp.port), { record: (r) => results.push(r) });
  await assert.rejects(() => mailer.sendNow({ to: "user@example.com", subject: "S", text: "t", html: "<p>t</p>" }), /535.*Authentication credentials invalid/);
  await smtp.close();
  assert.equal(results[0]!.status, "failed");
  assert.match(results[0]!.error!, /535/);
});

test("a queued message never throws into the caller, and the failure is recorded", async () => {
  const results: MailResult[] = [];
  // Nothing is listening on this port: the connection is refused.
  const mailer = createMailer(() => cfgFor(1, { timeoutMs: 1500 }), { record: (r) => results.push(r) });
  mailer.send({ to: "user@example.com", subject: "S", text: "t", html: "<p>t</p>", kind: "signin" });
  await mailer.idle();
  assert.equal(results.length, 1);
  assert.equal(results[0]!.status, "failed");
});

test("the connection test reports the greeting, the capabilities and that the credentials were accepted", async () => {
  const smtp = await fakeSmtp();
  const r = await probe(cfgFor(smtp.port));
  await smtp.close();
  assert.match(r.greeting, /mock\.smtp ESMTP ready/);
  assert.ok(r.capabilities.some((c) => c.startsWith("AUTH ")));
  assert.equal(r.authenticated, true);
  assert.equal(r.tls, false);
  assert.equal(smtp.messages.length, 0, "a connection test must not send a message");
});

test("STARTTLS against a server that does not offer it fails with advice, not a TLS error", async () => {
  const smtp = await fakeSmtp({ noStartTls: true });
  await assert.rejects(() => probe(cfgFor(smtp.port, { security: "starttls" })), /does not offer STARTTLS/);
  await smtp.close();
});

test("the mailer is off, and says so, while nothing is configured", async () => {
  const mailer = createMailer(() => undefined);
  assert.equal(mailer.enabled, false);
  await assert.rejects(() => mailer.sendNow({ to: "a@b.test", subject: "S", text: "t", html: "t" }), /not configured/);
});

// ---------------------------------------------------------------- the settings an administrator edits

test("with no saved settings the environment is in force; saving in the portal takes over", async () => {
  const store = new LicenceStore(":memory:");
  const env = loadConfig({ SMTP_HOST: "smtp.env.test", SMTP_USER: "env@example.com", SMTP_PASS: "env pass word", NOTIFY_EMAIL: "ops@example.com" });
  const portal = new Portal(store.db, { envMail: env.mail, envNotifyEmail: env.notifyEmail });
  const actor: Actor = { kind: "user", user: portal.createUser({ email: "root@sn.test", name: "Root", password: "root-pass-12345", platformRole: "super_admin" }) };

  assert.equal(portal.settings.source(), "environment");
  assert.equal(portal.mailConfig()!.host, "smtp.env.test");
  assert.equal(portal.mailConfig()!.pass, "envpassword", "Gmail app-password spacing is removed");
  assert.equal(portal.mailNotifications().operator, "ops@example.com");

  portal.updateMailSettings(actor, { host: "smtp.saved.test", port: 587, security: "starttls", user: "saved@example.com", pass: "saved-pass", fromEmail: "no-reply@example.com", enabled: true });
  assert.equal(portal.settings.source(), "database");
  const cfg = portal.mailConfig()!;
  assert.equal(cfg.host, "smtp.saved.test");
  assert.equal(cfg.security, "starttls");
  assert.equal(cfg.pass, "saved-pass");

  // An update that leaves the password out keeps it; "" clears it and, with it, the ability to send.
  portal.updateMailSettings(actor, { fromName: "Netras QA" });
  assert.equal(portal.mailConfig()!.pass, "saved-pass");
  assert.equal(portal.mailConfig()!.fromName, "Netras QA");
  portal.updateMailSettings(actor, { pass: "", enabled: false });
  assert.equal(portal.settings.mail().pass, "");
  assert.equal(portal.mailConfig(), undefined, "email is off once it is switched off");

  // Reverting forgets the saved row, environment settings apply again, and both changes are audited.
  portal.resetMailSettings(actor, "moving the credentials back to the environment");
  assert.equal(portal.settings.source(), "environment");
  assert.equal(portal.mailConfig()!.host, "smtp.env.test");
  const actions = portal.listAudit({ action: "settings." }).map((r) => r.action);
  assert.deepEqual(actions.slice(0, 1), ["settings.mail_reset"]);
  assert.equal(actions.filter((a) => a === "settings.mail_update").length, 3);
  store.close();
});

test("the password is never readable through the settings view, and the audit trail holds no secret", async () => {
  const store = new LicenceStore(":memory:");
  const portal = new Portal(store.db);
  const actor: Actor = { kind: "user", user: portal.createUser({ email: "root@sn.test", name: "Root", password: "root-pass-12345", platformRole: "super_admin" }) };
  portal.updateMailSettings(actor, { host: "smtp.test", user: "u@example.com", pass: "top-secret-value", fromEmail: "no-reply@example.com", enabled: true });
  const view = portal.mailSettings();
  assert.equal((view as Record<string, unknown>).pass, undefined);
  assert.equal(view.passwordSet, true);
  assert.equal(view.ready, true);
  const entry = portal.listAudit({ action: "settings.mail_update" })[0]!;
  assert.ok(!JSON.stringify(entry).includes("top-secret-value"), "the audit entry must not hold the password");
  assert.deepEqual(entry.details.changed, ["enabled", "host", "user", "password", "fromEmail"]);
  // What is in the database is ciphertext, not the password.
  const stored = store.db.prepare("SELECT value FROM settings WHERE key = 'mail'").get() as { value: string };
  assert.ok(!stored.value.includes("top-secret-value"));
  assert.match(JSON.parse(stored.value).pass, /^gcm\$/);
  store.close();
});

test("settings that would not work are refused, with a message that says what to do", async () => {
  const store = new LicenceStore(":memory:");
  const portal = new Portal(store.db);
  const actor: Actor = { kind: "user", user: portal.createUser({ email: "root@sn.test", name: "Root", password: "root-pass-12345", platformRole: "super_admin" }) };
  const bad = (patch: Record<string, unknown>, re: RegExp) => assert.throws(() => portal.updateMailSettings(actor, patch as never), re);
  bad({ port: 0 }, /port must be a whole number/);
  bad({ port: 70000 }, /port must be a whole number/);
  bad({ host: "not a host" }, /must be a host name/);
  bad({ fromEmail: "nope" }, /From address must be an email address/);
  bad({ notifyEmail: "nope" }, /operator address must be an email address/);
  bad({ timeoutMs: 10 }, /timeout must be between/);
  bad({ enabled: true }, /host name before switching email on/);
  bad({ enabled: true, host: "smtp.test", fromEmail: "a@b.test" }, /username and password/);
  // A password must never cross the internet unencrypted: "none" is for a local relay only.
  bad({ enabled: true, host: "smtp.public.test", fromEmail: "a@b.test", security: "none", authMethod: "none" }, /only allowed to a relay/);
  portal.updateMailSettings(actor, { enabled: true, host: "127.0.0.1", port: 25, fromEmail: "a@b.test", security: "none", authMethod: "none" });
  assert.equal(portal.mailSettings().ready, true);
  store.close();
});

// ---------------------------------------------------------------- over HTTP

let url = "";
let close: () => Promise<void>;
let portal: Portal;

before(async () => {
  const config = { ...loadConfig({}), databasePath: ":memory:" };
  const store = new LicenceStore(":memory:");
  portal = new Portal(store.db);
  const mailer = createMailer(() => portal.mailConfig(), { record: (r) => portal.recordMail(r) });
  const server = createApp({ config, store, brain: new RuleBrain(), log: () => {}, portal, mailer, notifier: createNotifier(mailer, () => ({ operator: portal.mailNotifications().operator, notices: portal.mailNotifications().notices })) });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  close = () => new Promise<void>((r) => (server.closeAllConnections(), server.close(() => (store.close(), r()))));
  portal.createUser({ email: "root@sn.test", name: "Root", password: "root-pass-12345", platformRole: "super_admin" });
  portal.createUser({ email: "money@sn.test", name: "Bill", password: "bill-pass-12345", platformRole: "billing_admin" });
  portal.createUser({ email: "audit@sn.test", name: "Aud", password: "aud-pass-123456", platformRole: "security_auditor" });
});
after(() => close());

async function signIn(email: string, password: string): Promise<string> {
  const r = await fetch(`${url}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json", "X-SN-CSRF": "1" }, body: JSON.stringify({ email, password }) });
  assert.equal(r.status, 200);
  return r.headers.get("set-cookie")!.split(";")[0]!;
}
const call = (cookie: string, path: string, init: RequestInit = {}) =>
  fetch(`${url}${path}`, { ...init, headers: { cookie, ...(init.body ? { "Content-Type": "application/json", "X-SN-CSRF": "1" } : {}), ...(init.headers as Record<string, string>) } });

test("only the right platform roles can read and change the email settings", async () => {
  const root = await signIn("root@sn.test", "root-pass-12345");
  const billing = await signIn("money@sn.test", "bill-pass-12345");
  const auditor = await signIn("audit@sn.test", "aud-pass-123456");

  assert.equal((await call(root, "/api/v1/admin/settings/email")).status, 200);
  assert.equal((await call(auditor, "/api/v1/admin/settings/email")).status, 200, "a security auditor may read the configuration");
  assert.equal((await call(billing, "/api/v1/admin/settings/email")).status, 403);
  assert.equal((await call(auditor, "/api/v1/admin/settings/email", { method: "PATCH", body: JSON.stringify({ fromName: "Nope" }) })).status, 403, "reading is not changing");
  assert.equal((await call(billing, "/api/v1/admin/settings/email", { method: "PATCH", body: JSON.stringify({ fromName: "Nope" }) })).status, 403);
});

test("the settings route answers without the password, saves changes and tests a real send", async () => {
  const smtp = await fakeSmtp();
  const cookie = await signIn("root@sn.test", "root-pass-12345");
  const settings = { enabled: true, host: "127.0.0.1", port: smtp.port, security: "none", authMethod: "login", user: "ops@example.com", pass: "secret-pass", fromEmail: "no-reply@example.com", fromName: "SpiderNetra", notifyEmail: "ops@example.com" };

  const saved = await (await call(cookie, "/api/v1/admin/settings/email", { method: "PATCH", body: JSON.stringify(settings) })).json() as any;
  assert.equal(saved.pass, undefined);
  assert.equal(saved.passwordSet, true);
  assert.equal(saved.source, "database");
  assert.equal(saved.ready, true);

  const tested = await (await call(cookie, "/api/v1/admin/settings/email/test", { method: "POST", body: JSON.stringify({}) })).json() as any;
  assert.equal(tested.authenticated, true);

  const sent = await (await call(cookie, "/api/v1/admin/settings/email/test-send", { method: "POST", body: JSON.stringify({ to: "someone@example.com" }) })).json() as any;
  assert.equal(sent.ok, true);
  assert.equal(sent.to, "someone@example.com");
  assert.equal(smtp.messages.length, 1);
  assert.match(smtp.messages[0]!, /Subject: SpiderNetra test email/);

  const log = await (await call(cookie, "/api/v1/admin/settings/email/log")).json() as any[];
  assert.equal(log[0].status, "sent");
  assert.equal(log[0].kind, "test");
  assert.equal(log[0].to, "someone@example.com");

  // An unsaved form is testable too: the settings in the request are used, not the stored ones.
  const refused = await call(cookie, "/api/v1/admin/settings/email/test", { method: "POST", body: JSON.stringify({ settings: { port: 1 } }) });
  assert.equal(refused.status, 502);
  assert.equal(((await refused.json()) as any).error.code, "smtp_failed");

  // An account email now goes out through the saved settings and is recorded.
  const before = smtp.messages.length;
  const r = await fetch(`${url}/api/v1/auth/register`, { method: "POST", headers: { "Content-Type": "application/json", "X-SN-CSRF": "1" }, body: JSON.stringify({ name: "New User", email: "new@example.com", password: "new-pass-123456", client: "portal" }) });
  assert.equal(r.status, 200);
  await new Promise((r) => setTimeout(r, 400));
  assert.ok(smtp.messages.length > before, "the welcome email was sent");
  const log2 = await (await call(cookie, "/api/v1/admin/settings/email/log")).json() as any[];
  assert.ok(log2.some((e) => e.kind === "welcome" && e.status === "sent"));

  // An administrator's password-reset link is emailed when email is on, with an absolute address.
  const created = await (await fetch(`${url}/api/v1/auth/register`, { method: "POST", headers: { "Content-Type": "application/json", "X-SN-CSRF": "1" }, body: JSON.stringify({ name: "Reset Me", email: "reset@example.com", password: "reset-pass-12345", client: "portal" }) })).json() as any;
  const reset = await (await call(cookie, `/api/v1/admin/users/${created.user.id}/password-reset`, { method: "POST", body: "{}" })).json() as any;
  assert.equal(reset.emailed, true);
  assert.match(reset.url, /^http:\/\/127\.0\.0\.1:\d+\/portal\/#\/reset\/snr_/);
  await new Promise((r) => setTimeout(r, 500));
  const resetMail = smtp.messages.find((m) => m.includes("Reset your SpiderNetra password"));
  assert.ok(resetMail, "the reset link was emailed");
  assert.ok(decodeParts(resetMail!).some((part) => part.includes(reset.url)), "the email holds the absolute link");

  await (await call(cookie, "/api/v1/admin/settings/email/revert", { method: "POST", body: JSON.stringify({ reason: "test over" }) })).json();
  const after = await (await call(cookie, "/api/v1/admin/settings/email")).json() as any;
  assert.equal(after.source, "none");
  assert.equal(after.ready, false);
  await smtp.close();
});

/** The text and HTML parts of a message, decoded, so a test can read what the recipient would see. */
function decodeParts(message: string): string[] {
  return message
    .split("Content-Transfer-Encoding: base64")
    .slice(1)
    .map((chunk) => Buffer.from(chunk.split("--sn-")[0]!.replace(/\s+/g, ""), "base64").toString("utf8"));
}
