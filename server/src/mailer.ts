// Outgoing email over SMTP with implicit TLS (Gmail: smtp.gmail.com:465 with an app password), using only node:tls.
// Mail is queued and sent in the background, one message at a time: a slow or failing mail server never delays a
// sign-up or sign-in, and a failure is logged, never shown to the user.
import { connect, type TLSSocket } from "node:tls";
import { randomUUID } from "node:crypto";

export type MailConfig = { host: string; port: number; user: string; pass: string; fromName: string };
export type Mail = { to: string; subject: string; text: string; html: string; replyTo?: string };
export type Mailer = { readonly enabled: boolean; send(mail: Mail): void; idle(): Promise<void> };
type Log = (e: Record<string, unknown>) => void;

/** A mailer that only logs: email is off until SMTP_USER and SMTP_PASS are set. */
export const NO_MAIL: Mailer = { enabled: false, send() {}, idle: async () => {} };

export function createMailer(cfg: MailConfig | undefined, log: Log): Mailer {
  if (!cfg) return NO_MAIL;
  let chain: Promise<void> = Promise.resolve();
  return {
    enabled: true,
    send(mail) {
      chain = chain.then(async () => {
        try {
          await deliver(cfg, mail);
          log({ event: "mail_sent", to: mail.to, subject: mail.subject });
        } catch (e) {
          log({ event: "mail_failed", to: mail.to, subject: mail.subject, error: e instanceof Error ? e.message : String(e) });
        }
      });
    },
    idle: () => chain,
  };
}

/** One SMTP conversation: EHLO, AUTH LOGIN, MAIL/RCPT/DATA, QUIT. */
async function deliver(cfg: MailConfig, mail: Mail): Promise<void> {
  const socket = await new Promise<TLSSocket>((resolve, reject) => {
    const s = connect({ host: cfg.host, port: cfg.port, servername: cfg.host }, () => resolve(s));
    s.once("error", reject);
    s.setTimeout(20_000, () => s.destroy(new Error("SMTP timed out")));
  });
  const reader = replies(socket);
  const expect = async (code: number) => {
    const r = await reader.next();
    if (r.code !== code) throw new Error(`SMTP ${r.code}: ${r.text.slice(0, 200)}`);
  };
  const cmd = async (line: string, code: number) => {
    socket.write(line + "\r\n");
    await expect(code);
  };
  try {
    await expect(220);
    await cmd("EHLO spidernetra", 250);
    await cmd("AUTH LOGIN", 334);
    await cmd(Buffer.from(cfg.user).toString("base64"), 334);
    await cmd(Buffer.from(cfg.pass).toString("base64"), 235);
    await cmd(`MAIL FROM:<${cfg.user}>`, 250);
    await cmd(`RCPT TO:<${mail.to}>`, 250);
    await cmd("DATA", 354);
    await cmd(message(cfg, mail), 250);
    socket.write("QUIT\r\n");
  } finally {
    socket.end();
  }
}

/** Reads SMTP replies (multi-line "250-…" continued until "250 …"). */
function replies(socket: TLSSocket) {
  let buf = "";
  const queue: { code: number; text: string }[] = [];
  const waiting: ((r: { code: number; text: string }) => void)[] = [];
  let lines: string[] = [];
  socket.on("data", (d) => {
    buf += d.toString("utf8");
    let i: number;
    while ((i = buf.indexOf("\r\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 2);
      lines.push(line);
      if (/^\d{3} /.test(line) || /^\d{3}$/.test(line)) {
        const r = { code: Number(line.slice(0, 3)), text: lines.join("\n") };
        lines = [];
        const w = waiting.shift();
        if (w) w(r);
        else queue.push(r);
      }
    }
  });
  return {
    next: () =>
      new Promise<{ code: number; text: string }>((resolve, reject) => {
        const r = queue.shift();
        if (r) return resolve(r);
        waiting.push(resolve);
        socket.once("close", () => reject(new Error("SMTP connection closed")));
      }),
  };
}

const header = (s: string) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${Buffer.from(s).toString("base64")}?=`);
const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64").replace(/.{76}/g, "$&\r\n");

/** The full RFC 5322 message, text and HTML alternatives, ending with the "." line. */
function message(cfg: MailConfig, mail: Mail): string {
  const boundary = `sn-${randomUUID()}`;
  return [
    `From: ${header(cfg.fromName)} <${cfg.user}>`,
    `To: <${mail.to}>`,
    ...(mail.replyTo ? [`Reply-To: <${mail.replyTo}>`] : []),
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
