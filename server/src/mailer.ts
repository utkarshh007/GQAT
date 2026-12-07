// Outgoing email over SMTP, using only node:net and node:tls (no dependencies).
//
// Any SMTP server works: implicit TLS (465, e.g. Gmail with an app password), STARTTLS (587, e.g. Microsoft 365,
// Amazon SES, Mailgun) or an unencrypted relay (25, inside a trusted network only). Credentials are optional: an
// internal relay that authorises by IP needs none.
//
// Account mail is queued and sent in the background, one message at a time, so a slow or failing mail server never
// delays a sign-up or sign-in: a failure is logged and recorded, never shown to the user. The configuration is read
// again for every message (`createMailer` takes a function), so changing it in the portal takes effect at once.
// `sendOnce` and `probe` are the foreground paths the portal's "Send test email" and "Test connection" use, and they
// report the SMTP error verbatim so an operator can fix the configuration.
import { connect as netConnect, type Socket } from "node:net";
import { connect as tlsConnect, type TLSSocket } from "node:tls";
import { randomUUID } from "node:crypto";

/** How the connection is encrypted: implicit TLS from the first byte, STARTTLS upgrade, or not at all. */
export type MailSecurity = "tls" | "starttls" | "none";
/** Which SMTP AUTH mechanism to use. "auto": PLAIN or LOGIN, whichever the server offers; "none": do not authenticate. */
export type MailAuth = "auto" | "login" | "plain" | "none";

export type MailConfig = {
  host: string;
  port: number;
  security: MailSecurity;
  user: string;
  pass: string;
  authMethod: MailAuth;
  /** The display name in the From header. */
  fromName: string;
  /** The envelope sender and the address in the From header. */
  fromEmail: string;
  /** Default Reply-To for messages that do not set their own; empty: none. */
  replyTo: string;
  /** Verify the server's TLS certificate. Turn off only for a relay with a self-signed certificate. */
  rejectUnauthorized: boolean;
  timeoutMs: number;
};

export type Mail = { to: string; subject: string; text: string; html: string; replyTo?: string; kind?: string };
export type MailResult = { to: string; subject: string; kind: string; status: "sent" | "failed"; error?: string; host: string; ms: number };
/** What the server said when asked: the greeting, what it can do, and whether the credentials were accepted. */
export type MailProbe = { host: string; port: number; security: MailSecurity; greeting: string; capabilities: string[]; tls: boolean; authenticated: boolean; ms: number };

export type Mailer = {
  /** True when a usable configuration is set right now (host and a From address). */
  readonly enabled: boolean;
  /** Queues a message; never throws and never waits for the mail server. */
  send(mail: Mail): void;
  /** Sends one message and waits for the result. Throws with the SMTP error when it fails. */
  sendNow(mail: Mail): Promise<MailResult>;
  /** Resolves when the queue is empty (tests, shutdown). */
  idle(): Promise<void>;
};

type Log = (e: Record<string, unknown>) => void;
/** The configuration, read again for every message, or undefined when email is switched off. */
type Source = MailConfig | undefined | (() => MailConfig | undefined);

/** A mailer that only logs: email is off until an SMTP server is configured. */
export const NO_MAIL: Mailer = {
  enabled: false,
  send() {},
  async sendNow(): Promise<MailResult> {
    throw new Error("email is not configured");
  },
  idle: async () => {},
};

export function createMailer(source: Source, opts: { log?: Log; record?: (r: MailResult) => void } = {}): Mailer {
  const resolve = (): MailConfig | undefined => (typeof source === "function" ? source() : source);
  const log = opts.log ?? (() => {});
  const finish = (r: MailResult) => {
    log({ event: r.status === "sent" ? "mail_sent" : "mail_failed", to: r.to, subject: r.subject, kind: r.kind, host: r.host, ms: r.ms, error: r.error });
    try {
      opts.record?.(r);
    } catch (e) {
      log({ event: "mail_record_failed", error: e instanceof Error ? e.message : String(e) });
    }
  };
  const attempt = async (cfg: MailConfig, mail: Mail): Promise<MailResult> => {
    const started = Date.now();
    const base = { to: mail.to, subject: mail.subject, kind: mail.kind ?? "other", host: cfg.host };
    try {
      await deliver(cfg, mail);
      return { ...base, status: "sent", ms: Date.now() - started };
    } catch (e) {
      return { ...base, status: "failed", error: e instanceof Error ? e.message : String(e), ms: Date.now() - started };
    }
  };

  let chain: Promise<void> = Promise.resolve();
  return {
    get enabled() {
      return !!resolve();
    },
    send(mail) {
      chain = chain.then(async () => {
        const cfg = resolve();
        // Email switched off is not a delivery failure: the message is dropped with a log line and nothing else,
        // so the portal's mail log stays a record of what the mail server actually did.
        if (!cfg) return log({ event: "mail_skipped", to: mail.to, subject: mail.subject, kind: mail.kind ?? "other", reason: "email is not configured" });
        finish(await attempt(cfg, mail));
      });
    },
    async sendNow(mail) {
      const cfg = resolve();
      if (!cfg) throw new Error("email is not configured");
      const r = await attempt(cfg, mail);
      finish(r);
      if (r.status === "failed") throw new Error(r.error ?? "sending failed");
      return r;
    },
    idle: () => chain,
  };
}

/** Sends one message with the given configuration, outside the queue. Throws the SMTP error. Used by test sends. */
export async function sendOnce(cfg: MailConfig, mail: Mail): Promise<number> {
  const started = Date.now();
  await deliver(cfg, mail);
  return Date.now() - started;
}

/** Connects, greets, upgrades to TLS and authenticates, then quits without sending: the "Test connection" button. */
export async function probe(cfg: MailConfig): Promise<MailProbe> {
  const started = Date.now();
  const s = await open(cfg);
  try {
    const authenticated = await authenticate(s, cfg);
    await s.cmd("QUIT", 221).catch(() => {});
    return { host: cfg.host, port: cfg.port, security: cfg.security, greeting: s.greeting, capabilities: s.capabilities, tls: s.tls, authenticated, ms: Date.now() - started };
  } finally {
    s.close();
  }
}

// ---------------------------------------------------------------- one SMTP conversation

/** EHLO, STARTTLS and AUTH as configured, then MAIL/RCPT/DATA and QUIT. */
async function deliver(cfg: MailConfig, mail: Mail): Promise<void> {
  const s = await open(cfg);
  try {
    await authenticate(s, cfg);
    await s.cmd(`MAIL FROM:<${address(cfg.fromEmail)}>`, 250);
    await s.cmd(`RCPT TO:<${address(mail.to)}>`, 250);
    await s.cmd("DATA", 354);
    await s.cmd(message(cfg, mail), 250);
    await s.cmd("QUIT", 221).catch(() => {});
  } finally {
    s.close();
  }
}

type Session = {
  greeting: string;
  capabilities: string[];
  tls: boolean;
  cmd(line: string, code: number): Promise<{ code: number; text: string }>;
  close(): void;
};

/** Opens the connection, reads the greeting, says EHLO, and upgrades to TLS when STARTTLS is configured. */
async function open(cfg: MailConfig): Promise<Session> {
  let socket: Socket | TLSSocket = await dial(cfg);
  let reader = replies(socket);
  let tls = cfg.security === "tls";
  const state = { greeting: "", capabilities: [] as string[] };

  const expect = async (code: number) => {
    const r = await reader.next();
    if (r.code !== code) throw new Error(`SMTP ${r.code}: ${r.text.replace(/\s+/g, " ").trim().slice(0, 300)}`);
    return r;
  };
  const cmd = async (line: string, code: number) => {
    socket.write(line + "\r\n");
    return expect(code);
  };
  const hello = async () => {
    const r = await cmd("EHLO spidernetra", 250);
    state.capabilities = r.text
      .split("\n")
      .slice(1)
      .map((l) => l.slice(4).trim())
      .filter(Boolean);
  };

  try {
    state.greeting = (await expect(220)).text.trim();
    await hello();
    if (cfg.security === "starttls") {
      if (!state.capabilities.some((c) => /^STARTTLS\b/i.test(c))) throw new Error("the server does not offer STARTTLS; use implicit TLS (port 465) or turn encryption off");
      await cmd("STARTTLS", 220);
      socket.removeAllListeners("data");
      socket = await upgrade(socket, cfg);
      reader = replies(socket);
      tls = true;
      await hello(); // the capability list after the upgrade is the one that counts (AUTH is often offered only then)
    }
  } catch (e) {
    socket.destroy();
    throw e;
  }
  return {
    get greeting() {
      return state.greeting;
    },
    get capabilities() {
      return state.capabilities;
    },
    get tls() {
      return tls;
    },
    cmd,
    close: () => socket.destroy(),
  };
}

function dial(cfg: MailConfig): Promise<Socket | TLSSocket> {
  return new Promise((resolve, reject) => {
    const onTimeout = (s: Socket) => s.destroy(new Error(`SMTP timed out after ${cfg.timeoutMs} ms (${cfg.host}:${cfg.port})`));
    const s =
      cfg.security === "tls"
        ? tlsConnect({ host: cfg.host, port: cfg.port, servername: cfg.host, rejectUnauthorized: cfg.rejectUnauthorized }, () => ready(s))
        : netConnect({ host: cfg.host, port: cfg.port }, () => ready(s));
    const ready = (sock: Socket | TLSSocket) => {
      sock.off("error", reject);
      sock.on("error", () => {}); // after the handshake, errors surface as a closed connection on the next read
      resolve(sock);
    };
    s.once("error", reject);
    s.setTimeout(cfg.timeoutMs, () => onTimeout(s));
  });
}

function upgrade(socket: Socket, cfg: MailConfig): Promise<TLSSocket> {
  return new Promise((resolve, reject) => {
    const t = tlsConnect({ socket, servername: cfg.host, rejectUnauthorized: cfg.rejectUnauthorized }, () => {
      t.off("error", reject);
      t.on("error", () => {});
      t.setTimeout(cfg.timeoutMs, () => t.destroy(new Error(`SMTP timed out after ${cfg.timeoutMs} ms (${cfg.host}:${cfg.port})`)));
      resolve(t);
    });
    t.once("error", reject);
  });
}

/** AUTH as configured. Returns false when no credentials were sent (authMethod "none", or none set). */
async function authenticate(s: Session, cfg: MailConfig): Promise<boolean> {
  if (cfg.authMethod === "none" || !cfg.user || !cfg.pass) return false;
  const offered = (s.capabilities.find((c) => /^AUTH\b/i.test(c)) ?? "").toUpperCase();
  const mechanism = cfg.authMethod === "auto" ? (offered.includes("PLAIN") || !offered.includes("LOGIN") ? "plain" : "login") : cfg.authMethod;
  if (mechanism === "plain") {
    await s.cmd(`AUTH PLAIN ${b64line(`\0${cfg.user}\0${cfg.pass}`)}`, 235);
  } else {
    await s.cmd("AUTH LOGIN", 334);
    await s.cmd(b64line(cfg.user), 334);
    await s.cmd(b64line(cfg.pass), 235);
  }
  return true;
}

type Reply = { code: number; text: string };

/** Reads SMTP replies (multi-line "250-…" continued until "250 …"). One set of listeners, however many reads. */
function replies(socket: Socket) {
  let buf = "";
  const queue: Reply[] = [];
  const waiting: { resolve: (r: Reply) => void; reject: (e: Error) => void }[] = [];
  let lines: string[] = [];
  let failure: Error | null = null;
  const fail = (e?: Error) => {
    failure ??= e instanceof Error ? e : new Error("SMTP connection closed");
    while (waiting.length) waiting.shift()!.reject(failure);
  };
  socket.on("close", () => fail());
  socket.on("error", fail);
  socket.on("data", (d: Buffer) => {
    buf += d.toString("utf8");
    let i: number;
    while ((i = buf.indexOf("\r\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 2);
      lines.push(line);
      if (/^\d{3} /.test(line) || /^\d{3}$/.test(line)) {
        const r: Reply = { code: Number(line.slice(0, 3)), text: lines.join("\n") };
        lines = [];
        const w = waiting.shift();
        if (w) w.resolve(r);
        else queue.push(r);
      }
    }
  });
  return {
    next: () =>
      new Promise<Reply>((resolve, reject) => {
        const r = queue.shift();
        if (r) return resolve(r);
        if (failure) return reject(failure);
        waiting.push({ resolve, reject });
      }),
  };
}

// ---------------------------------------------------------------- the message

const header = (s: string) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${Buffer.from(s).toString("base64")}?=`);
const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64").replace(/.{76}/g, "$&\r\n");
const b64line = (s: string) => Buffer.from(s, "utf8").toString("base64");
/** Strips anything that could add a header or a second address to an envelope command. */
const address = (s: string) => s.trim().replace(/[\r\n<>,;\s]/g, "");

/** The full RFC 5322 message, text and HTML alternatives, ending with the "." line. */
function message(cfg: MailConfig, mail: Mail): string {
  const boundary = `sn-${randomUUID()}`;
  const replyTo = mail.replyTo ?? cfg.replyTo;
  return [
    `From: ${header(cfg.fromName)} <${address(cfg.fromEmail)}>`,
    `To: <${address(mail.to)}>`,
    ...(replyTo ? [`Reply-To: <${address(replyTo)}>`] : []),
    `Subject: ${header(mail.subject)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${randomUUID()}@spidernetra>`,
    "MIME-Version: 1.0",
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    "",
    `--${boundary}`,
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: base64",
    "",
    b64(mail.text),
    `--${boundary}`,
    "Content-Type: text/html; charset=utf-8",
    "Content-Transfer-Encoding: base64",
    "",
    b64(mail.html),
    `--${boundary}--`,
    ".",
  ].join("\r\n");
}
