// Functional: find forms, fill them with valid data and then invalid data (empty, too long, wrong format, boundary
// numbers), and check the app accepts the good and refuses the bad with a visible message. Logs in with each test
// account and repeats as that role.
import type { Account } from "../../shared/types.ts";
import type { PageInfo, RawField, RawForm } from "../digest.ts";
import { fieldKind, invalidVariants, validValue, type Variant } from "../inputs.ts";
import { classifyOutcome } from "../outcome.ts";
import { canSubmitForm } from "../risky.ts";
import { canonicalUrl, inScope } from "../scope.ts";
import { fieldName, type Session, shortUrl } from "../session.ts";
import { bodyText, knownPages } from "./common.ts";

const MAX_ATTEMPTS_PER_FORM = 12;
const MAX_FORMS = 25;
const FIRST_ROUND = 6;

type Attempt = { field?: RawField; variant?: Variant };

export async function runFunctional(s: Session, deadline: number): Promise<void> {
  const tested = new Set<string>();
  await testAllForms(s, deadline, tested, "");
  for (const acct of s.cfg.accounts) {
    if (Date.now() > deadline - 5000) return;
    const ok = await login(s, acct);
    if (!ok) continue;
    s.trailPrefix = [`Sign in as the "${acct.role}" test account (${acct.username}) at ${acct.loginUrl}`];
    const info = await s.read();
    for (const l of info.raw.links) s.enqueue(l.href, { page: canonicalUrl(s.currentUrl), text: l.text });
    await testAllForms(s, deadline, tested, acct.role);
    s.trailPrefix = [];
  }
}

type FormJob = { page: string; index: number; name: string; attempts: Attempt[]; next: number; submittable: boolean };

async function testAllForms(s: Session, deadline: number, tested: Set<string>, role: string): Promise<void> {
  const pages = await knownPages(s, 12, deadline);
  const jobs: FormJob[] = [];
  for (const page of pages) {
    if (Date.now() > deadline || jobs.length >= MAX_FORMS) break;
    if (!(await s.navigate(page))) continue;
    const info = await s.read();
    for (let i = 0; i < info.raw.forms.length; i++) {
      const form = info.raw.forms[i]!;
      const key = `${role}|${new URL(page).pathname}|${i}|${form.fields.map((f) => f.type).join(",")}`;
      if (tested.has(key) || !form.fields.length) continue;
      if (form.fields.some((f) => f.type === "password")) continue; // logins are only used with configured accounts
      tested.add(key);
      const name = formName(form, info, i);
      const sub = info.raw.controls.find((c) => c.id === form.submitId);
      const blocking = sub ? (info.riskyReasons.get(sub.id) ?? []).filter((r) => r !== "submit") : [];
      if (sub && blocking.length) {
        s.skippedRisky.add(`form "${name}" on ${shortUrl(page)} (${blocking.join(", ")})`);
        continue;
      }
      jobs.push({ page, index: i, name, attempts: planAttempts(form), next: 0, submittable: canSubmitForm(form.method, s.cfg.safety) });
    }
  }
  s.say(`Functional: ${jobs.length} form(s) to test: ${jobs.map((j) => `"${j.name}"`).join(", ") || "none"}.`);
  // Every form first gets its most telling attempts, then the rest while time remains.
  for (const limit of [FIRST_ROUND, MAX_ATTEMPTS_PER_FORM]) {
    for (const job of jobs) {
      while (job.next < Math.min(limit, job.attempts.length)) {
        if (Date.now() > deadline) return;
        s.check();
        await runAttempt(s, job, job.attempts[job.next++]!);
      }
    }
  }
}

function formName(form: RawForm, info: PageInfo, index: number): string {
  const sub = info.raw.controls.find((c) => c.id === form.submitId);
  return form.heading || sub?.text || `form ${index + 1}`;
}

/** Valid data first, then each field's invalid variants, round-robin so every field gets its most telling ones. */
export function planAttempts(form: Pick<RawForm, "fields">, max = MAX_ATTEMPTS_PER_FORM): Attempt[] {
  const out: Attempt[] = [{}];
  const perField = form.fields
    .filter((f) => f.type !== "password" && f.type !== "file" && f.type !== "hidden")
    .map((f) => invalidVariants(fieldKind(f), f).map((v) => ({ field: f, variant: v })));
  for (let round = 0; out.length < max; round++) {
    let any = false;
    for (const list of perField) {
      const a = list[round];
      if (a && out.length < max) {
        out.push(a);
        any = true;
      }
    }
    if (!any) break;
  }
  return out;
}

async function runAttempt(s: Session, job: FormJob, attempt: Attempt): Promise<void> {
  const { page, index, name } = job;
  if (!(await s.navigate(page))) return;
  const info = await s.read();
  const form = info.raw.forms[index];
  if (!form) return;
  await fill(s, form, attempt);
  const formSel = `[data-netras-id="${form.id}"]`;
  if (!job.submittable) {
    const valid = await s.evaluate<boolean>(`(() => { const f = document.querySelector('${formSel}'); return f ? f.checkValidity() : true; })()`).catch(() => true);
    if (attempt.variant?.expect === "refuse" && valid && attempt.field) {
      s.addFinding({ severity: "info", kind: "form-validation-missing", title: `Form "${name}": the browser does not catch ${attempt.variant.name} in the ${fieldName(attempt.field)}`, detail: `With ${attempt.variant.name} the form passes the browser's own validation. It was not submitted (safety level ${s.cfg.safety}), so the server may still refuse it.`, screenshot: false, expectation: "Observe that the browser shows no validation message." });
    }
    return;
  }
  const before = await bodyText(s);
  const urlBefore = s.currentUrl;
  const freshSub = info.raw.controls.find((c) => c.id === form.submitId);
  // Validity is judged on the filled form, just before submitting: many forms clear their fields after a successful
  // submit, and an emptied required field must not read as a refusal.
  const invalidBefore = await s.evaluate<boolean>(`(() => { const f = document.querySelector('${formSel}'); return !!f && !f.noValidate && !f.checkValidity(); })()`).catch(() => false);
  const { w } = await s.capture(async () => {
    if (freshSub) {
      if (!(await s.click(freshSub, false))) await submitByScript(s, formSel);
    } else await submitByScript(s, formSel);
    await s.settle(5000);
  });
  // The browser blocked it only if the form was invalid when submitted and nothing was sent.
  const nativeInvalid = invalidBefore && w.requests === 0 && !w.navigated;
  const after = await s.read().catch(() => null);
  const afterText = after ? after.raw.text : await bodyText(s);
  const verdict = classifyOutcome({
    beforeText: before,
    afterText,
    visibleErrors: after?.raw.errors ?? [],
    beforeErrors: info.raw.errors,
    nativeInvalid,
    statuses: w.statuses,
    exceptions: w.exceptions.length,
    urlChanged: canonicalUrl(urlBefore) !== canonicalUrl(s.currentUrl),
  });
  if (w.blocked.length && verdict.outcome !== "crashed") return; // the safety net stopped the submission
  const what = attempt.variant && attempt.field ? `${attempt.variant.name} in the ${fieldName(attempt.field)}` : "valid data";
  s.say(`Form "${name}" with ${what}: ${verdict.outcome} (${verdict.why}).`);
  if (!attempt.variant) {
    if (verdict.outcome === "crashed") s.addFinding({ severity: "critical", kind: "form-crash", title: `Form "${name}" fails with valid data`, detail: `Submitting the form on ${shortUrl(page)} with valid data failed: ${verdict.why}.`, expectation: `Observe the failure: ${verdict.why}.` });
    else if (verdict.outcome === "refused") s.addFinding({ severity: "major", kind: "form-rejects-valid", title: `Form "${name}" rejects valid data`, detail: `Submitting the form on ${shortUrl(page)} with valid data was refused: ${verdict.why}.`, expectation: `Observe the refusal: ${verdict.why}.` });
    return;
  }
  const field = attempt.field!;
  if (verdict.outcome === "crashed") {
    s.addFinding({ severity: "critical", kind: "form-crash", title: `Form "${name}" crashes on ${attempt.variant.name} in the ${fieldName(field)}`, detail: `Entering ${attempt.variant.name} in the ${fieldName(field)} and submitting makes the application fail: ${verdict.why}. It should refuse the input with a clear message instead.`, expectation: `Observe the failure: ${verdict.why}.` });
  } else if (verdict.outcome === "accepted" && attempt.variant.expect === "refuse") {
    s.addFinding({ severity: attempt.variant.severity, kind: "form-accepts-invalid", title: `Form "${name}" accepts ${attempt.variant.name} in the ${fieldName(field)}`, detail: `The form on ${shortUrl(page)} accepted ${attempt.variant.name} ("${attempt.variant.value.slice(0, 40)}") without any validation message: ${verdict.why}.`, expectation: `Observe that the form is accepted (${verdict.why}) instead of showing a validation error.` });
  }
}

async function submitByScript(s: Session, formSel: string): Promise<void> {
  s.step("Submit the form (press Enter)");
  await s.evaluate(`(() => { const f = document.querySelector('${formSel}'); if (f) { if (f.requestSubmit) f.requestSubmit(); else f.submit(); } })()`);
  s.actions++;
}

async function fill(s: Session, form: RawForm, attempt: Attempt): Promise<void> {
  for (const f of form.fields) {
    s.check();
    const kind = fieldKind(f);
    const target = attempt.field && attempt.field.name === f.name && attempt.field.label === f.label && attempt.field.type === f.type;
    if (kind === "password" || kind === "file") continue;
    if (kind === "checkbox") {
      if (f.required || /agree|accept|terms|consent/i.test(f.label)) await s.setChecked(f, !(target && attempt.variant?.name.startsWith("empty")));
      continue;
    }
    if (kind === "radio") continue;
    if (kind === "select") {
      const v = target ? attempt.variant!.value : validValue("select", f);
      if (v || target) await s.selectOption(f, v);
      continue;
    }
    const value = target ? attempt.variant!.value : validValue(kind, f);
    if (target && value === "") s.step(`Leave the ${fieldName(f)} empty`);
    await s.type(f, value, target && value === "" ? "" : undefined);
    if (target && value === "") s.trail.pop();
  }
}

/** Signs in with a configured test account. The password is typed only into that account's login page. */
export async function login(s: Session, acct: Account): Promise<boolean> {
  if (!acct.loginUrl || !inScope(acct.loginUrl, s.cfg.scope)) {
    s.say(`Test account "${acct.role}": login URL ${acct.loginUrl || "(none)"} is outside the scope; skipped.`);
    return false;
  }
  if (!(await s.navigate(acct.loginUrl))) return false;
  if (new URL(s.currentUrl).pathname !== new URL(acct.loginUrl).pathname) {
    s.say(`Test account "${acct.role}": the login page redirected to ${shortUrl(s.currentUrl)}; not typing the password there.`);
    return false;
  }
  const info = await s.read();
  const form = info.raw.forms.find((f) => f.fields.some((x) => x.type === "password"));
  if (!form) {
    s.say(`Test account "${acct.role}": no login form found on ${shortUrl(acct.loginUrl)}.`);
    return false;
  }
  const pw = form.fields.find((x) => x.type === "password")!;
  const user = form.fields.find((x) => x.type !== "password" && x.type !== "checkbox" && x.type !== "hidden");
  const before = await bodyText(s);
  const urlBefore = s.currentUrl;
  s.allowWrites = true;
  try {
    if (user) await s.type(user, acct.username);
    await s.type(pw, acct.password, `Type the password of the "${acct.role}" test account into the ${fieldName(pw)}`);
    const sub = info.raw.controls.find((c) => c.id === form.submitId);
    const { w } = await s.capture(async () => {
      // A configured login is always allowed, whatever the safety level says about submitting forms.
      if (!sub || !(await s.click(sub, false))) await submitByScript(s, `[data-netras-id="${form.id}"]`);
      await s.settle(6000);
    });
    const after = await s.read().catch(() => null);
    const v = classifyOutcome({ beforeText: before, afterText: after?.raw.text ?? "", visibleErrors: after?.raw.errors ?? [], nativeInvalid: false, statuses: w.statuses, exceptions: w.exceptions.length, urlChanged: canonicalUrl(urlBefore) !== canonicalUrl(s.currentUrl) });
    if (v.outcome === "refused" || v.outcome === "crashed") {
      s.addFinding({ severity: "major", kind: "login-failed", title: `Login with the "${acct.role}" test account failed`, detail: `Signing in as ${acct.username} at ${shortUrl(acct.loginUrl)} did not work: ${v.why}. Check the account, or the login flow is broken.`, expectation: `Observe: ${v.why}.` });
      return false;
    }
    s.say(`Signed in as "${acct.role}" (${acct.username}).`);
    return true;
  } finally {
    s.allowWrites = false;
  }
}
