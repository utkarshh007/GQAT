// Signing in with a configured test account. Works on the login pages real apps have: a <form> or none (React/Vue
// screens), a login URL that redirects (/ → /login?next=…), a two-step screen (email, Continue, then password), a
// submit button or just Enter. Success is judged by the password field going away, not by the absence of an error.
// The password is only ever typed into a login page inside the scope.
import type { Account } from "../shared/types.ts";
import type { PageInfo, RawControl } from "./digest.ts";
import { canonicalUrl, inScope, scopeRoot } from "./scope.ts";
import { type Session, shortUrl } from "./session.ts";

const USERISH = /user|e-?mail|login|account|identifier|phone|mobile|handle/i;
const SUBMITISH = /^\s*(sign ?in|log ?in|login|continue|next|submit|proceed|enter|go|verify)\b/i;
// "Sign in with Google" and friends leave the site: never the way in for a test account.
const SSO = /\b(with|via|using)\b|google|microsoft|github|apple|facebook|linkedin|okta|sso|saml|passkey|magic link/i;
const CODE_FIELD = /\b(one[- ]time|otp|verification code|2fa|two[- ]factor|authenticator|security code|captcha|code)\b/i;
// Where apps usually keep their sign-in page, tried when the configured URL shows no login form.
const LOGIN_PATHS = ["/login", "/signin", "/sign-in", "/auth/login", "/auth/signin", "/account/login", "/users/sign_in", "/user/login", "/admin/login"];

export type LoginFields = { user?: RawControl; pw?: RawControl; submit?: RawControl; code?: RawControl };

const label = (c: RawControl) => [c.text, c.ariaLabel, c.name, c.elId, c.title].join(" ");
const enabled = (c: RawControl) => !c.disabled;

/** The login controls on a page, from its controls in document order. Pure; unit tested. */
export function loginFields(controls: RawControl[]): LoginFields {
  const inputs = controls.filter((c) => c.tag === "input" && enabled(c));
  const pw = inputs.find((c) => c.inputType === "password");
  const texty = inputs.filter((c) => /^(text|email|tel|)$/.test(c.inputType));
  let user: RawControl | undefined;
  if (pw) {
    const before = texty.filter((c) => controls.indexOf(c) < controls.indexOf(pw) && !CODE_FIELD.test(label(c)));
    const sameForm = pw.formId ? before.filter((c) => c.formId === pw.formId) : [];
    const pool = sameForm.length ? sameForm : before;
    user = pool.find((c) => c.inputType === "email" || USERISH.test(label(c))) ?? pool[pool.length - 1];
  } else {
    user = texty.find((c) => c.inputType === "email" || USERISH.test(label(c)));
  }
  const anchor = pw ?? user;
  const buttons = controls.filter((c) => enabled(c) && !c.href && (c.tag === "button" || c.role === "button" || c.inputType === "submit"));
  const named = (c: RawControl) => SUBMITISH.test(c.text || c.value || c.ariaLabel) && !SSO.test(`${c.text} ${c.value} ${c.ariaLabel}`);
  let submit: RawControl | undefined;
  if (anchor?.formId) submit = buttons.find((c) => c.formId === anchor.formId && c.submits && !SSO.test(`${c.text} ${c.value}`)) ?? buttons.find((c) => c.formId === anchor.formId && named(c));
  submit ??= buttons.find((c) => named(c) && (!anchor || controls.indexOf(c) > controls.indexOf(anchor)));
  const code = !pw ? inputs.find((c) => /^(text|tel|number|)$/.test(c.inputType) && CODE_FIELD.test(label(c))) : undefined;
  return { user, pw, submit, code };
}

/** Re-reads the page until `ok` holds or `ms` pass: login screens of single-page apps render after the load event. */
async function readUntil(s: Session, ok: (i: PageInfo) => boolean, ms: number): Promise<PageInfo> {
  const end = Date.now() + ms;
  let info = await s.read();
  while (!ok(info) && Date.now() < end) {
    await new Promise((r) => setTimeout(r, 600));
    s.check();
    info = await s.read();
  }
  return info;
}

const hasLoginForm = (i: PageInfo) => {
  const f = loginFields(i.raw.controls);
  return !!(f.pw || (f.user && f.submit));
};

/**
 * Opens the login page: the configured URL, else the scope root, else the usual login paths. `alreadyIn` is set when
 * the configured login URL itself sent the browser on to a working page with no login form: the browser already has
 * a session on the site (a login page redirects signed-in visitors to the app).
 */
async function openLoginPage(s: Session, acct: Account): Promise<{ info: PageInfo | null; alreadyIn: string | null }> {
  const root = scopeRoot(s.cfg.scope);
  const tried = new Set<string>();
  const candidates = [acct.loginUrl, root, ...(root ? LOGIN_PATHS.map((p) => new URL(p, root).href) : [])].filter((u): u is string => !!u && inScope(u, s.cfg.scope));
  let alreadyIn: string | null = null;
  for (const url of candidates) {
    if (tried.has(canonicalUrl(url))) continue;
    tried.add(canonicalUrl(url));
    if (!(await s.navigate(url))) continue;
    // A login page may redirect (to /login?next=…): fine while it stays in scope. Outside it (single sign-on) the
    // password is never typed.
    if (!inScope(s.currentUrl, s.cfg.scope)) {
      s.say(`Test account "${acct.role}": ${shortUrl(url)} sent the browser to ${shortUrl(s.currentUrl)}, outside the scope (single sign-on?); not typing the password there.`);
      await s.ensureInScope();
      continue;
    }
    const info = await readUntil(s, hasLoginForm, 8000);
    if (hasLoginForm(info)) return { info, alreadyIn: null };
    const status = s.docs.get(canonicalUrl(s.currentUrl))?.status ?? 200;
    if (url === acct.loginUrl && status < 400 && new URL(s.currentUrl).pathname !== new URL(url).pathname) alreadyIn = s.currentUrl;
    // A page linking to the sign-in page ("Sign in" in the header): follow that link next.
    const link = info.raw.links.find((l) => /^\s*(sign ?in|log ?in|login)\b/i.test(l.text) && inScope(l.href, s.cfg.scope) && !tried.has(canonicalUrl(l.href)));
    if (link) candidates.splice(candidates.indexOf(url) + 1, 0, link.href);
  }
  return { info: null, alreadyIn };
}

/** What Session.type needs to know about a control. */
const field = (c: RawControl) => ({ id: c.id, type: c.inputType || "text", label: c.text || c.ariaLabel || c.name, tag: c.tag });

/** Clears the tested site's cookies and storage so another test account can sign in. Nothing else is touched. */
export async function signOut(s: Session): Promise<void> {
  const root = scopeRoot(s.cfg.scope);
  if (!root) return;
  await s.send("Storage.clearDataForOrigin", { origin: new URL(root).origin, storageTypes: "cookies,local_storage,session_storage,indexeddb" }).catch(() => {});
  s.signedInAs = null;
  s.say("Signed out (cleared this site's cookies and storage) to switch test accounts.");
}

/** How a sign-in attempt behaves. `quiet`: a probe (the default-credential check), not the run's test account: a refused
 * sign-in is not logged or reported, and a successful one does not become the run's session. */
export type LoginOptions = { quiet?: boolean };

/** Signs in with a configured test account. Returns true when the run is signed in afterwards. */
export async function login(s: Session, acct: Account, opts: LoginOptions = {}): Promise<boolean> {
  const failed = (s: Session, acct: Account, why: string) => (opts.quiet ? false : failedSignIn(s, acct, why));
  if (!acct.password) {
    s.say(`Test account "${acct.role}" has no password (passwords are forgotten when the browser closes); enter it again in the scan settings.`);
    return false;
  }
  if (s.signedInAs && s.signedInAs !== acct.role) await signOut(s);
  const { info, alreadyIn } = await openLoginPage(s, acct);
  if (!info) {
    // A probe proves nothing without a login form to type into (an existing session is not its success).
    if (opts.quiet) return false;
    if (s.signedInAs === acct.role) return true;
    if (alreadyIn) {
      s.say(`Test account "${acct.role}": ${shortUrl(acct.loginUrl)} leads straight to ${shortUrl(alreadyIn)} with no login form: this browser is already signed in to the site; the scan continues with that session.`);
      s.signedInAs = acct.role;
      return true;
    }
    return failed(s, acct, `no login form (a password field) was found at ${shortUrl(acct.loginUrl || scopeRoot(s.cfg.scope) || "")} or the usual login addresses. Put the address of the sign-in page in the account's login URL`);
  }
  const loginPage = s.currentUrl;
  s.allowWrites = true;
  try {
    let f = loginFields(info.raw.controls);
    // Two-step sign-in: the name first, then the password on the next screen.
    const failures = s.typeFailures;
    if (!f.pw && f.user) {
      if (!(await s.type(field(f.user), acct.username)) || s.typeFailures > failures) return failed(s, acct, `the ${f.user.text || "username"} field could not be filled in`);
      await submit(s, f);
      const next = await readUntil(s, (i) => !!loginFields(i.raw.controls).pw, 8000);
      f = loginFields(next.raw.controls);
      if (!f.pw) return failed(s, acct, "after entering the username, no password field appeared");
    } else if (f.user && (!(await s.type(field(f.user), acct.username)) || s.typeFailures > failures)) return failed(s, acct, `the ${f.user.text || "username"} field could not be filled in`);
    const pw = f.pw!;
    if (!(await s.type({ ...field(pw), type: "password" }, acct.password, `Type the password of the "${acct.role}" test account into the password field`)) || s.typeFailures > failures) return failed(s, acct, "the password field could not be filled in");
    const errorsBefore = (await s.read().catch(() => null))?.raw.errors ?? [];
    const { w } = await s.capture(async () => {
      await submit(s, f);
      await s.settle(3000);
    });
    // Signed in when the password field is gone (the app moved on); give slow logins up to 12 s.
    const after = await readUntil(s, (i) => !loginFields(i.raw.controls).pw || i.raw.errors.some((e) => !errorsBefore.includes(e)), 12000);
    const left = loginFields(after.raw.controls);
    if (left.code) {
      if (!opts.quiet) s.say(`Test account "${acct.role}": the site asks for a one-time code or CAPTCHA after the password; the spider cannot complete that step. Use an account without two-factor sign-in for scans.`);
      return false;
    }
    if (left.pw) {
      const err = after.raw.errors.find((e) => !errorsBefore.includes(e));
      const fivexx = w.statuses.find((x) => x >= 500);
      if (fivexx || w.exceptions.length) {
        if (!opts.quiet) s.addFinding({ severity: "major", kind: "login-failed", title: `Signing in fails with ${fivexx ? `HTTP ${fivexx}` : "a JavaScript error"}`, detail: `Signing in as the "${acct.role}" test account at ${shortUrl(loginPage)} made ${fivexx ? `the server answer HTTP ${fivexx}` : `the page throw: ${w.exceptions[0]}`}.`, url: loginPage, expectation: fivexx ? `Observe the HTTP ${fivexx} response in DevTools → Network.` : "Observe the error in DevTools → Console." });
        return false;
      }
      return failed(s, acct, err ? `the site refused the sign-in: "${err.slice(0, 120)}". Check the username and password` : "the login page stayed open after submitting (wrong username or password?)");
    }
    if (opts.quiet) return true;
    s.signedInAs = acct.role;
    s.loginPath = new URL(loginPage).pathname;
    s.say(`Signed in as "${acct.role}" (${acct.username}).`);
    return true;
  } finally {
    s.allowWrites = false;
  }
}

/** Presses the sign-in button, or Enter in the last field (what a user does when there is no button). */
async function submit(s: Session, f: LoginFields): Promise<void> {
  if (f.submit && (await s.click(f.submit, false))) return;
  const field = f.pw ?? f.user;
  if (field) await s.evaluate(`document.querySelector('[data-netras-id="${field.id}"]')?.focus()`).catch(() => {});
  await s.key("Enter");
}

/** A sign-in that did not work: said in the run log and noted in the report, not counted as a site defect (the
 * account details are the usual cause). */
function failedSignIn(s: Session, acct: Account, why: string): false {
  s.say(`Could not sign in as "${acct.role}" (${acct.username}): ${why}.`);
  s.addFinding({ severity: "info", kind: "login-failed", title: `Could not sign in as the "${acct.role}" test account`, detail: `The spider could not sign in as ${acct.username}: ${why}. Pages behind the login were not tested with this account.`, screenshot: true, expectation: `Observe: ${why}.` });
  return false;
}
