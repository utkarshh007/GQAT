// Platform settings that an administrator edits in the portal instead of in the environment, starting with the SMTP
// configuration for outgoing email, plus the log of every delivery attempt.
//
// Where the settings come from. The environment (SMTP_* and friends) is the starting point and the fallback: with no
// saved settings the server uses it unchanged, and the portal shows the values as read-only. Saving in the portal
// writes one JSON row to `settings`, and from then on that row is what the mailer uses; "Revert to environment"
// deletes the row. Every save and every reset is audited by the caller.
//
// The SMTP password. It cannot be hashed (the server has to present it to the mail server), so it is encrypted with
// AES-256-GCM and never leaves the server: the API answers with `passwordSet: true` and nothing else. The key comes
// from SETTINGS_KEY when that is set, which is the only arrangement that protects the password in a database backup.
// With SETTINGS_KEY unset, a key is generated once and kept in the same database, which hides the password from a
// casual read of the table or a stray log line but not from anyone holding the file; the portal says so plainly.
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { invalid } from "./errors.ts";
import type { MailAuth, MailConfig, MailResult, MailSecurity } from "../mailer.ts";
import { newId } from "./security.ts";

export const MAIL_SECURITIES: MailSecurity[] = ["tls", "starttls", "none"];
export const MAIL_AUTHS: MailAuth[] = ["auto", "login", "plain", "none"];
/** The port each security mode listens on by convention; offered by the portal when the mode changes. */
export const MAIL_DEFAULT_PORTS: Record<MailSecurity, number> = { tls: 465, starttls: 587, none: 25 };
/** Which account emails are sent. Each can be switched off without touching the SMTP configuration. */
export type MailNotices = { welcome: boolean; signin: boolean; operator: boolean };

/** Everything the operator configures: the SMTP connection, the sender, who gets operator notices, and which mails go out. */
export type MailSettings = MailConfig & {
  /** The master switch: off keeps the configuration but sends nothing. */
  enabled: boolean;
  /** Where sign-up and sign-in notices for the operator go; empty: none are sent. */
  notifyEmail: string;
  notices: MailNotices;
};

/** What the API returns: the settings without the password, plus where they come from and who last changed them. */
export type MailSettingsView = Omit<MailSettings, "pass"> & {
  passwordSet: boolean;
  source: "database" | "environment" | "none";
  /** Whether the environment also has a configuration to fall back to. */
  environmentConfigured: boolean;
  /** "environment" (SETTINGS_KEY) or "database" (generated, stored beside the password). */
  keySource: "environment" | "database";
  updatedAt: string | null;
  updatedBy: string | null;
  /** True when the SMTP connection is usable right now: enabled, with a host, a sender and any credentials needed. */
  ready: boolean;
};

export type MailPatch = Partial<Omit<MailSettings, "notices">> & { notices?: Partial<MailNotices> };

const DEFAULT_NOTICES: MailNotices = { welcome: true, signin: true, operator: true };

/** Used when nothing is configured anywhere, so the portal has a sensible form to fill in rather than empty boxes. */
export const MAIL_BLANK: MailSettings = {
  enabled: false,
  host: "",
  port: 465,
  security: "tls",
  user: "",
  pass: "",
  authMethod: "auto",
  fromName: "SpiderNetra",
  fromEmail: "",
  replyTo: "",
  rejectUnauthorized: true,
  timeoutMs: 20_000,
  notifyEmail: "",
  notices: { ...DEFAULT_NOTICES },
};

const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const HOSTNAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/i;

export class Settings {
  private readonly db: DatabaseSync;
  private readonly now: () => Date;
  private readonly envMail: MailSettings | undefined;
  private readonly envKey: string | undefined;

  constructor(db: DatabaseSync, now: () => Date, opts: { key?: string; envMail?: MailConfig; envNotifyEmail?: string } = {}) {
    this.db = db;
    this.now = now;
    this.envKey = opts.key;
    this.envMail = opts.envMail ? { ...opts.envMail, enabled: true, notifyEmail: opts.envNotifyEmail ?? opts.envMail.fromEmail, notices: { ...DEFAULT_NOTICES } } : undefined;
  }

  // ---------------------------------------------------------------- the settings row

  private row(key: string): { value: string; updated_at: string; updated_by_label: string | null } | undefined {
    return this.db.prepare("SELECT value, updated_at, updated_by_label FROM settings WHERE key = ?").get(key) as any;
  }

  private write(key: string, value: unknown, by: { id: string | null; label: string } | null): void {
    const at = this.now().toISOString();
    this.db
      .prepare("INSERT INTO settings (key, value, updated_at, updated_by, updated_by_label) VALUES (?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by, updated_by_label = excluded.updated_by_label")
      .run(key, JSON.stringify(value), at, by?.id ?? null, by?.label ?? null);
  }

  // ---------------------------------------------------------------- mail settings

  /** The saved settings, or the environment's, or blanks. The password is decrypted: never send this to a client. */
  mail(): MailSettings {
    const r = this.row("mail");
    if (!r) return this.envMail ? { ...this.envMail } : { ...MAIL_BLANK, notices: { ...DEFAULT_NOTICES } };
    const saved = JSON.parse(r.value) as Record<string, unknown>;
    const base = { ...MAIL_BLANK, ...(this.envMail ?? {}) };
    const s: MailSettings = {
      enabled: bool(saved.enabled, base.enabled),
      host: str(saved.host, base.host),
      port: num(saved.port, base.port),
      security: pick(saved.security, MAIL_SECURITIES, base.security),
      user: str(saved.user, ""),
      pass: this.decrypt(str(saved.pass, "")),
      authMethod: pick(saved.authMethod, MAIL_AUTHS, base.authMethod),
      fromName: str(saved.fromName, base.fromName),
      fromEmail: str(saved.fromEmail, base.fromEmail),
      replyTo: str(saved.replyTo, ""),
      rejectUnauthorized: bool(saved.rejectUnauthorized, true),
      timeoutMs: num(saved.timeoutMs, base.timeoutMs),
      notifyEmail: str(saved.notifyEmail, ""),
      notices: { ...DEFAULT_NOTICES, ...(typeof saved.notices === "object" && saved.notices ? (saved.notices as MailNotices) : {}) },
    };
    return s;
  }

  /** Where the settings in force come from. */
  source(): "database" | "environment" | "none" {
    if (this.row("mail")) return "database";
    return this.envMail ? "environment" : "none";
  }

  /** The settings as the API shows them: no password, plus provenance. */
  view(): MailSettingsView {
    const s = this.mail();
    const r = this.row("mail");
    const { pass, ...rest } = s;
    return {
      ...rest,
      passwordSet: !!pass,
      source: this.source(),
      environmentConfigured: !!this.envMail,
      keySource: this.envKey ? "environment" : "database",
      updatedAt: r?.updated_at ?? null,
      updatedBy: r?.updated_by_label ?? null,
      ready: !!this.config(),
    };
  }

  /** The configuration the mailer uses, or undefined when email is off or incomplete. Read for every message. */
  config(): MailConfig | undefined {
    const s = this.mail();
    if (!s.enabled) return undefined;
    if (!s.host || !s.fromEmail) return undefined;
    if (s.authMethod !== "none" && (!s.user || !s.pass)) return undefined;
    const { enabled, notifyEmail, notices, ...cfg } = s;
    return cfg;
  }

  /** Where operator notices go, and which account emails are switched on. */
  notifications(): { operator: string; notices: MailNotices } {
    const s = this.mail();
    return { operator: s.notifyEmail.trim(), notices: s.notices };
  }

  /**
   * Validates and saves a change. Only the fields present are changed; a `pass` left out keeps the stored password,
   * and `pass: ""` clears it. Returns the new view. The caller audits, with `changed` for the details.
   */
  updateMail(patch: MailPatch, by: { id: string | null; label: string } | null): { view: MailSettingsView; changed: string[] } {
    const before = this.mail();
    const next: MailSettings = {
      ...before,
      ...stripUndefined(patch),
      notices: { ...before.notices, ...(patch.notices ?? {}) },
    };
    next.host = next.host.trim().toLowerCase();
    next.user = next.user.trim();
    next.fromName = next.fromName.trim();
    next.fromEmail = next.fromEmail.trim();
    next.replyTo = next.replyTo.trim();
    next.notifyEmail = next.notifyEmail.trim();
    validateMail(next);
    const changed = Object.keys(next).filter((k) => {
      const a = (before as Record<string, unknown>)[k];
      const b = (next as Record<string, unknown>)[k];
      if (k === "pass") return a !== b; // recorded as a boolean below, never as a value
      return JSON.stringify(a) !== JSON.stringify(b);
    });
    this.write(
      "mail",
      { ...next, pass: next.pass ? this.encrypt(next.pass) : "" },
      by,
    );
    return { view: this.view(), changed: changed.map((k) => (k === "pass" ? "password" : k)) };
  }

  /** Deletes the saved settings: the environment's configuration (or none) is in force again. */
  resetMail(): MailSettingsView {
    this.db.prepare("DELETE FROM settings WHERE key = ?").run("mail");
    return this.view();
  }

  /**
   * The configuration to test with: the saved settings overlaid with whatever the operator has typed but not saved,
   * so "Test connection" checks the form on screen. Throws when it is not complete enough to try.
   */
  draft(patch: MailPatch = {}): MailConfig {
    const merged: MailSettings = { ...this.mail(), ...stripUndefined(patch), notices: { ...this.mail().notices, ...(patch.notices ?? {}) } };
    merged.host = merged.host.trim().toLowerCase();
    merged.fromEmail = merged.fromEmail.trim();
    merged.user = merged.user.trim();
    validateMail({ ...merged, enabled: true });
    if (!merged.host) throw invalid("enter the SMTP server's host name first");
    if (!merged.fromEmail) throw invalid("enter the From address first");
    if (merged.authMethod !== "none" && (!merged.user || !merged.pass)) throw invalid("enter the SMTP username and password, or set authentication to none");
    const { enabled, notifyEmail, notices, ...cfg } = merged;
    return cfg;
  }

  // ---------------------------------------------------------------- the mail log

  /** Records one delivery attempt. Never throws: a failure to log must not break sending. */
  recordMail(r: MailResult): void {
    try {
      this.db
        .prepare("INSERT INTO mail_log (id, at, kind, to_email, subject, host, status, error, ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .run(newId("mail"), this.now().toISOString(), r.kind.slice(0, 40), r.to.slice(0, 254), r.subject.slice(0, 300), r.host.slice(0, 254), r.status, r.error?.slice(0, 500) ?? null, Math.round(r.ms));
      // Keep the newest 2000 attempts; this table is a diagnostic aid, not a record to keep.
      this.db.prepare("DELETE FROM mail_log WHERE id NOT IN (SELECT id FROM mail_log ORDER BY at DESC, id DESC LIMIT 2000)").run();
    } catch {
      /* ignored on purpose */
    }
  }

  mailLog(limit = 50): { id: string; at: string; kind: string; to: string; subject: string; host: string; status: string; error: string | null; ms: number }[] {
    const rows = this.db.prepare("SELECT * FROM mail_log ORDER BY at DESC, id DESC LIMIT ?").all(Math.min(500, Math.max(1, limit))) as any[];
    return rows.map((r) => ({ id: r.id, at: r.at, kind: r.kind, to: r.to_email, subject: r.subject, host: r.host, status: r.status, error: r.error ?? null, ms: Number(r.ms) }));
  }

  /** How delivery has been going lately, for the status card. */
  mailStats(): { sent: number; failed: number; lastSentAt: string | null; lastFailure: { at: string; error: string | null } | null } {
    const c = this.db.prepare("SELECT status, COUNT(*) AS n FROM mail_log GROUP BY status").all() as { status: string; n: number }[];
    const sent = Number(c.find((r) => r.status === "sent")?.n ?? 0);
    const failed = Number(c.find((r) => r.status === "failed")?.n ?? 0);
    const lastSent = this.db.prepare("SELECT at FROM mail_log WHERE status = 'sent' ORDER BY at DESC LIMIT 1").get() as any;
    const lastFail = this.db.prepare("SELECT at, error FROM mail_log WHERE status = 'failed' ORDER BY at DESC LIMIT 1").get() as any;
    return { sent, failed, lastSentAt: lastSent?.at ?? null, lastFailure: lastFail ? { at: lastFail.at, error: lastFail.error ?? null } : null };
  }

  // ---------------------------------------------------------------- secrets at rest

  /** The AES key: SETTINGS_KEY when set, else one generated once and kept in the settings table. */
  private key(): Buffer {
    if (this.envKey) return keyFromSecret(this.envKey);
    const r = this.row("secret_key");
    if (r) return Buffer.from(JSON.parse(r.value) as string, "base64");
    const generated = randomBytes(32);
    this.write("secret_key", generated.toString("base64"), null);
    return generated;
  }

  private encrypt(plain: string): string {
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", this.key(), iv);
    const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
    return `gcm$${iv.toString("base64url")}$${c.getAuthTag().toString("base64url")}$${ct.toString("base64url")}`;
  }

  private decrypt(stored: string): string {
    if (!stored) return "";
    const parts = stored.split("$");
    if (parts.length !== 4 || parts[0] !== "gcm") return "";
    try {
      const d = createDecipheriv("aes-256-gcm", this.key(), Buffer.from(parts[1]!, "base64url"));
      d.setAuthTag(Buffer.from(parts[2]!, "base64url"));
      return Buffer.concat([d.update(Buffer.from(parts[3]!, "base64url")), d.final()]).toString("utf8");
    } catch {
      // A changed or lost SETTINGS_KEY: treat the password as unset rather than crash. The portal shows "not set".
      return "";
    }
  }
}

/** 32 bytes from SETTINGS_KEY: hex or base64 when it is exactly that long, otherwise derived from the text. */
function keyFromSecret(secret: string): Buffer {
  const s = secret.trim();
  if (/^[0-9a-f]{64}$/i.test(s)) return Buffer.from(s, "hex");
  const b = Buffer.from(s, "base64");
  if (b.length === 32 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(s)) return b;
  return scryptSync(s, "spidernetra/settings", 32, { N: 16384, r: 8, p: 1 });
}

/** The rules the portal and the API both enforce. Messages say what to do, not just what is wrong. */
export function validateMail(s: MailSettings): void {
  if (s.host && !HOSTNAME.test(s.host) && !/^\d{1,3}(\.\d{1,3}){3}$/.test(s.host)) throw invalid("the SMTP host must be a host name like smtp.gmail.com, or an IP address");
  if (s.host.length > 253) throw invalid("the SMTP host is too long");
  if (!Number.isInteger(s.port) || s.port < 1 || s.port > 65535) throw invalid("the SMTP port must be a whole number from 1 to 65535");
  if (!MAIL_SECURITIES.includes(s.security)) throw invalid("encryption must be tls, starttls or none");
  if (!MAIL_AUTHS.includes(s.authMethod)) throw invalid("authentication must be auto, login, plain or none");
  if (s.user.length > 254) throw invalid("the SMTP username is too long");
  if (s.pass.length > 400) throw invalid("the SMTP password is too long");
  if (s.fromName.length > 80) throw invalid("the sender name must be at most 80 characters");
  if (s.fromEmail && !EMAIL.test(s.fromEmail)) throw invalid("the From address must be an email address");
  if (s.replyTo && !EMAIL.test(s.replyTo)) throw invalid("the Reply-To address must be an email address, or empty");
  if (s.notifyEmail && !EMAIL.test(s.notifyEmail)) throw invalid("the operator address must be an email address, or empty");
  if (!Number.isInteger(s.timeoutMs) || s.timeoutMs < 1000 || s.timeoutMs > 120_000) throw invalid("the timeout must be between 1000 and 120000 milliseconds");
  // Switching email on means the server will try to send: everything it needs must be there.
  if (s.enabled) {
    if (!s.host) throw invalid("enter the SMTP server's host name before switching email on");
    if (!s.fromEmail) throw invalid("enter the From address before switching email on");
    if (s.authMethod !== "none" && (!s.user || !s.pass)) throw invalid("enter the SMTP username and password, or set authentication to none");
    if (s.security === "none" && !isLocal(s.host)) throw invalid("sending without encryption is only allowed to a relay on this machine or a private address");
  }
}

/** An unencrypted relay is accepted only on loopback or a private address: a password must never cross the internet. */
function isLocal(host: string): boolean {
  if (host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "::1" || host.endsWith(".internal") || host.endsWith(".local")) return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

const str = (v: unknown, d: string) => (typeof v === "string" ? v : d);
const num = (v: unknown, d: number) => (typeof v === "number" && Number.isFinite(v) ? v : d);
const bool = (v: unknown, d: boolean) => (typeof v === "boolean" ? v : d);
const pick = <T extends string>(v: unknown, allowed: T[], d: T): T => (typeof v === "string" && allowed.includes(v as T) ? (v as T) : d);
const stripUndefined = <T extends object>(o: T): Partial<T> => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;
