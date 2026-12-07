// Account emails: a welcome to each new user, a sign-in alert to the user, and a notice of every sign-up and sign-in
// to the SpiderNetra operator. Never includes a password, token or session id.
//
// Where the addresses and the switches come from: the platform settings in the portal (Settings -> Email), which
// start from the environment. `createNotifier` takes a function, so a change in the portal applies to the next email
// without a restart, and each notice can be switched off on its own.
import type { Mail, Mailer } from "../mailer.ts";
import type { MailNotices } from "./settings.ts";

export type SignupInfo = { name: string; email: string; company?: string; source: "extension" | "portal"; plan: string; scans: number | null };
export type SigninInfo = { name: string; email: string; client: "extension" | "portal"; ip: string; userAgent: string };

export type Notifier = { signup(u: SignupInfo): void; signin(u: SigninInfo): void };

export type NotifyOptions = {
  /** Where sign-up and sign-in notices for the operator go; empty: none are sent. */
  operator?: string;
  portalUrl?: string;
  /** Which of the three emails are switched on; unset: all of them. */
  notices?: MailNotices;
};

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const when = () => new Date().toLocaleString("en-IN", { timeZone: "Asia/Kolkata", dateStyle: "medium", timeStyle: "short" }) + " IST";
const where = (client: "extension" | "portal") => (client === "extension" ? "the SpiderNetra Chrome extension" : "the SpiderNetra portal");

/** Netras Tabletop look: white card, slate text, the Netras red rule. Content is escaped by the callers. */
export function layout(title: string, body: string): string {
  return `<!doctype html><html><body style="margin:0;background:#f3f6f9;font-family:'Open Sans',Segoe UI,Arial,sans-serif;color:#334155">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border:1px solid #e5e7eb;border-radius:8px">
<tr><td style="padding:18px 24px;border-bottom:2px solid #e10600;font-size:18px;font-weight:700;color:#0f172a">SpiderNetra</td></tr>
<tr><td style="padding:22px 24px;font-size:14px;line-height:1.55"><h1 style="margin:0 0 12px;font-size:18px;color:#0f172a">${title}</h1>${body}</td></tr>
<tr><td style="padding:14px 24px;border-top:1px solid #e5e7eb;font-size:12px;color:#617086">SpiderNetra by Netras · automated QA and security testing</td></tr>
</table></td></tr></table></body></html>`;
}
const rows = (r: [string, string][]) => `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:8px 0;font-size:14px">${r.map(([k, v]) => `<tr><td style="padding:3px 16px 3px 0;color:#617086">${esc(k)}</td><td style="padding:3px 0;color:#0f172a;font-weight:600">${esc(v)}</td></tr>`).join("")}</table>`;
const textRows = (r: [string, string][]) => r.map(([k, v]) => `${k}: ${v}`).join("\n");

/** The message the portal's "Send test email" sends: proof the SMTP settings work, with the settings it used. */
export function testMail(to: string, facts: [string, string][]): Mail {
  return {
    to,
    kind: "test",
    subject: "SpiderNetra test email: your SMTP settings work",
    text: `This is a test email from the SpiderNetra operations portal.\n\nIf you are reading it, outgoing email works: account emails (welcome, sign-in alerts and operator notices) will be delivered with these settings.\n\n${textRows(facts)}\n`,
    html: layout(
      "Your SMTP settings work",
      `<p>This is a test email from the SpiderNetra operations portal.</p><p>If you are reading it, outgoing email works: account emails (welcome, sign-in alerts and operator notices) will be delivered with these settings.</p>${rows(facts)}`,
    ),
  };
}

export function createNotifier(mailer: Mailer, opts: NotifyOptions | (() => NotifyOptions)): Notifier {
  const read = (): Required<Pick<NotifyOptions, "notices">> & NotifyOptions => {
    const o = typeof opts === "function" ? opts() : opts;
    return { ...o, notices: o.notices ?? { welcome: true, signin: true, operator: true } };
  };
  return {
    signup(u) {
      const o = read();
      const operator = o.operator?.trim() || undefined;
      const portal = o.portalUrl;
      const scans = u.scans === null ? "" : `${u.scans} scan${u.scans === 1 ? "" : "s"}`;
      const facts: [string, string][] = [["Name", u.name], ["Email", u.email], ...(u.company ? [["Company", u.company] as [string, string]] : []), ["Plan", `${u.plan}${scans ? ` (${scans})` : ""}`], ["Signed up from", where(u.source)], ["When", when()]];
      if (o.notices.welcome)
        mailer.send({
          to: u.email,
          kind: "welcome",
          replyTo: operator,
          subject: "Welcome to SpiderNetra: your account is ready",
          text: `Hi ${u.name},\n\nYour SpiderNetra account is ready. You are on the ${u.plan} plan${scans ? ` with ${scans}` : ""}.\n\nGetting started:\n1. Open the site you want to test in Chrome.\n2. Click the SpiderNetra icon and sign in with ${u.email}.\n3. Choose the test modes and press Start testing.\n\nOnly test sites you own or are authorised to test.${portal ? `\n\nYour account and reports: ${portal}` : ""}\n\nIf you did not create this account, reply to this email.\n\nThe SpiderNetra team`,
          html: layout(`Welcome, ${esc(u.name)}`, `<p>Your SpiderNetra account is ready. You are on the <b>${esc(u.plan)}</b> plan${scans ? ` with <b>${esc(scans)}</b>` : ""}.</p>
<p style="margin:14px 0 6px;font-weight:700;color:#0f172a">Getting started</p>
<ol style="margin:0 0 12px;padding-left:20px"><li>Open the site you want to test in Chrome.</li><li>Click the SpiderNetra icon and sign in with <b>${esc(u.email)}</b>.</li><li>Choose the test modes and press <b>Start testing</b>.</li></ol>
<p>Only test sites you own or are authorised to test.</p>${portal ? `<p><a href="${esc(portal)}" style="display:inline-block;background:#e10600;color:#ffffff;text-decoration:none;font-weight:600;padding:9px 16px;border-radius:6px">Open your account</a></p>` : ""}
<p style="color:#617086;font-size:13px">If you did not create this account, reply to this email.</p>`),
        });
      if (o.notices.operator && operator && operator.toLowerCase() !== u.email.toLowerCase())
        mailer.send({ to: operator, kind: "operator", subject: `New SpiderNetra account: ${u.name} <${u.email}>`, text: `A new account was created.\n\n${textRows(facts)}`, html: layout("New account created", rows(facts)) });
    },
    signin(u) {
      const o = read();
      const operator = o.operator?.trim() || undefined;
      const facts: [string, string][] = [["Account", `${u.name} <${u.email}>`], ["Signed in to", where(u.client)], ["When", when()], ["IP address", u.ip || "unknown"], ["Browser", u.userAgent.slice(0, 160) || "unknown"]];
      if (o.notices.signin)
        mailer.send({
          to: u.email,
          kind: "signin",
          replyTo: operator,
          subject: "New sign-in to your SpiderNetra account",
          text: `Hi ${u.name},\n\nYour SpiderNetra account was just signed in to.\n\n${textRows(facts.slice(1))}\n\nIf this was you, there is nothing to do. If not, reset your password now and reply to this email.\n\nThe SpiderNetra team`,
          html: layout("New sign-in to your account", `<p>Hi ${esc(u.name)}, your SpiderNetra account was just signed in to.</p>${rows(facts.slice(1))}<p>If this was you, there is nothing to do. If not, reset your password now and reply to this email.</p>`),
        });
      if (o.notices.operator && operator && operator.toLowerCase() !== u.email.toLowerCase())
        mailer.send({ to: operator, kind: "operator", subject: `SpiderNetra sign-in: ${u.email}`, text: `A user signed in.\n\n${textRows(facts)}`, html: layout("User signed in", rows(facts)) });
    },
  };
}
