// Page reading. `PAGE_READER` runs inside the tested page (via CDP Runtime.evaluate) and returns raw facts;
// `buildDigest` turns them into the contract's PageDigest, deciding which controls are risky. Pure apart from the
// in-page function, which is only ever stringified.
import type { Control, PageDigest, SafetyLevel } from "../shared/types.ts";
import { isRisky } from "./risky.ts";

export type RawControl = {
  id: string;
  tag: string;
  role: string;
  text: string;
  ariaLabel: string;
  title: string;
  name: string;
  elId: string;
  value: string;
  href: string;
  inputType: string;
  context: string;
  formMethod: string;
  formId: string;
  submits: boolean;
  disabled: boolean;
  box: { x: number; y: number; w: number; h: number };
};

export type RawField = {
  id: string;
  label: string;
  type: string;
  required: boolean;
  name: string;
  placeholder: string;
  min: string;
  max: string;
  maxLength: number;
  pattern: string;
  autocomplete: string;
  options: string[];
  /** False for a disabled or read-only field (the user cannot change it, so neither does the spider). */
  editable?: boolean;
};

export type RawForm = { id: string; method: string; action: string; fields: RawField[]; submitId: string; heading: string };

export type RawPage = {
  url: string;
  title: string;
  text: string;
  controls: RawControl[];
  forms: RawForm[];
  errors: string[];
  links: { href: string; text: string }[];
  mutations: number;
};

export type PageInfo = { digest: PageDigest; raw: RawPage; riskyReasons: Map<string, string[]> };

const MAX_TEXT = 4000;
const MAX_CONTROLS = 120;

export function buildDigest(raw: RawPage, level: SafetyLevel): PageInfo {
  const riskyReasons = new Map<string, string[]>();
  const controls: Control[] = [];
  for (const c of raw.controls) {
    if (controls.length >= MAX_CONTROLS) break;
    if (c.disabled) continue;
    const r = isRisky(
      {
        tag: c.tag,
        text: c.text,
        ariaLabel: c.ariaLabel,
        title: c.title,
        name: c.name,
        id: c.elId,
        value: c.value,
        href: c.href,
        inputType: c.inputType,
        context: c.context,
        formMethod: c.formMethod,
        submits: c.submits,
      },
      level,
    );
    if (r.risky) riskyReasons.set(c.id, r.reasons);
    const ctl: Control = { id: c.id, role: c.role, text: (c.text || c.ariaLabel || c.title || c.value || c.name).slice(0, 80), tag: c.tag, risky: r.risky, box: c.box };
    if (c.href) ctl.href = c.href;
    if (c.inputType) ctl.inputType = c.inputType;
    controls.push(ctl);
  }
  const digest: PageDigest = {
    url: raw.url,
    title: raw.title,
    text: raw.text.slice(0, MAX_TEXT),
    controls,
    forms: raw.forms.map((f) => ({ id: f.id, fields: f.fields.map((x) => ({ id: x.id, label: x.label, type: x.type, required: x.required })) })),
    errors: raw.errors.slice(0, 20),
  };
  return { digest, raw, riskyReasons };
}

const CARD = /\b(?:\d[ -]?){13,19}\b/g;

/**
 * Removes secrets before a digest leaves the browser for the Netras service: the configured passwords, anything shaped
 * like a card number, and the values of password/card-like fields (labels are kept). Text is truncated.
 */
export function sanitizeDigest(d: PageDigest, secrets: string[]): PageDigest {
  const scrub = (s: string) => {
    let out = s.replace(CARD, "[redacted-number]");
    for (const sec of secrets) if (sec && sec.length >= 3) out = out.split(sec).join("[redacted]");
    return out;
  };
  return {
    url: scrub(d.url),
    title: scrub(d.title),
    text: scrub(d.text).slice(0, MAX_TEXT),
    controls: d.controls.slice(0, MAX_CONTROLS).map((c) => ({ ...c, text: scrub(c.text), ...(c.href ? { href: scrub(c.href) } : {}) })),
    forms: d.forms.map((f) => ({ id: f.id, fields: f.fields.map((x) => ({ ...x, label: scrub(x.label) })) })),
    errors: d.errors.map(scrub),
  };
}

/** A short human name for a control, used in steps to reproduce: `button "Save"`. */
export function describeControl(c: Pick<RawControl, "tag" | "role" | "text" | "ariaLabel" | "title" | "name" | "value" | "inputType" | "href">): string {
  const name = (c.text || c.ariaLabel || c.title || c.value || c.name || "").replace(/\s+/g, " ").trim().slice(0, 60);
  let kind = c.role || c.tag;
  if (c.tag === "a") kind = "link";
  else if (c.tag === "button" || c.inputType === "submit" || c.inputType === "button") kind = "button";
  else if (c.tag === "input") kind = `${c.inputType || "text"} field`;
  else if (c.tag === "select") kind = "dropdown";
  else if (c.tag === "textarea") kind = "text area";
  return name ? `${kind} "${name}"` : `unnamed ${kind}`;
}

/**
 * Runs inside the tested page. Must be self-contained (it is stringified). Marks every interactive element with a
 * stable data-netras-id and returns raw facts about controls, forms, links and visible errors.
 */
export function PAGE_READER(): RawPage {
  const w = window as unknown as { __netras?: { mut: number; next: number; cls: number; obs?: boolean } };
  const st = (w.__netras = w.__netras || { mut: 0, next: 1, cls: 0 });
  if (!st.obs && document.body) {
    st.obs = true;
    new MutationObserver((m) => {
      st.mut += m.length;
    }).observe(document.documentElement, { subtree: true, childList: true, attributes: true, characterData: true });
  }
  const clean = (s: string | null | undefined, n = 120) => (s || "").replace(/\s+/g, " ").trim().slice(0, n);
  const visible = (el: Element) => {
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const cs = getComputedStyle(el);
    return cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0.05;
  };
  const idOf = (el: Element) => {
    let id = el.getAttribute("data-netras-id");
    if (!id) {
      id = "n" + st.next++;
      el.setAttribute("data-netras-id", id);
    }
    return id;
  };
  const labelOf = (el: Element): string => {
    const aria = el.getAttribute("aria-label");
    if (aria) return clean(aria);
    const lb = el.getAttribute("aria-labelledby");
    if (lb) {
      const t = lb
        .split(/\s+/)
        .map((i) => document.getElementById(i)?.textContent || "")
        .join(" ");
      if (clean(t)) return clean(t);
    }
    const input = el as HTMLInputElement;
    // A field often has the same label twice over (a visible one and a floating or error copy). Joining them gives
    // "Mobile Number Mobile Number Mobile Number", which then reads back in every title and reproduction step.
    if (input.labels && input.labels.length) {
      const seen = new Set<string>();
      const texts: string[] = [];
      for (const l of Array.from(input.labels)) {
        const t = clean(l.textContent);
        const k = t.toLowerCase();
        if (!t || seen.has(k)) continue;
        seen.add(k);
        texts.push(t);
      }
      if (texts.length) return clean(texts.join(" "));
    }
    return clean(el.getAttribute("title") || el.getAttribute("placeholder") || el.getAttribute("name") || "");
  };
  const ctxOf = (el: Element) => {
    const parts: string[] = [];
    const form = el.closest("form");
    if (form) {
      parts.push(form.getAttribute("action") || "", form.id || "", form.getAttribute("name") || "", form.getAttribute("aria-label") || "");
      const h = form.querySelector("h1,h2,h3,h4,legend");
      if (h) parts.push(h.textContent || "");
    }
    const dlg = el.closest("dialog,[role=dialog],[role=alertdialog],.modal");
    if (dlg) parts.push(dlg.getAttribute("aria-label") || "", (dlg.querySelector("h1,h2,h3,h4,p") || dlg).textContent || "");
    return clean(parts.join(" "), 300);
  };
  const methodOf = (form: HTMLFormElement | null) => {
    if (!form) return "";
    const m = form.getAttribute("method");
    if (m) return m.toLowerCase();
    return form.getAttribute("role") === "search" || form.querySelector("input[type=search]") ? "get" : "post";
  };
  const SEL =
    'a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], [role=tab], [role=menuitem], [role=checkbox], [role=switch], [role=option], [onclick], [contenteditable="true"]';
  const controls: RawPage["controls"] = [];
  for (const el of Array.from(document.querySelectorAll(SEL))) {
    if (!visible(el) && !(el instanceof HTMLInputElement && (el.type === "checkbox" || el.type === "radio"))) continue;
    if (controls.length >= 250) break;
    const r = el.getBoundingClientRect();
    const tag = el.tagName.toLowerCase();
    const input = el as HTMLInputElement;
    const form = (input.form as HTMLFormElement | null) || el.closest("form");
    const type = (el.getAttribute("type") || (tag === "button" ? "submit" : tag === "input" ? "text" : "")).toLowerCase();
    const submits = !!form && ((tag === "button" && type === "submit") || (tag === "input" && (type === "submit" || type === "image")));
    const imgAlt = el.querySelector("img[alt]")?.getAttribute("alt") || "";
    controls.push({
      id: idOf(el),
      tag,
      role: el.getAttribute("role") || (tag === "a" ? "link" : tag === "button" ? "button" : tag === "select" ? "combobox" : tag === "textarea" ? "textbox" : tag === "input" ? (type === "checkbox" ? "checkbox" : type === "radio" ? "radio" : type === "submit" || type === "button" ? "button" : "textbox") : tag),
      text: clean(tag === "input" || tag === "select" || tag === "textarea" ? labelOf(el) : (el as HTMLElement).innerText || el.textContent || imgAlt, 80),
      ariaLabel: clean(el.getAttribute("aria-label")),
      title: clean(el.getAttribute("title")),
      name: clean(el.getAttribute("name")),
      elId: clean(el.id),
      value: tag === "input" && (type === "submit" || type === "button") ? clean(input.value) : "",
      href: tag === "a" ? (el as HTMLAnchorElement).href : "",
      inputType: tag === "input" || tag === "button" ? type : "",
      context: ctxOf(el),
      formMethod: methodOf(form),
      formId: form ? idOf(form) : "",
      submits,
      // :disabled also covers controls inside a disabled <fieldset>, which keep .disabled === false.
      disabled: el.matches(":disabled") || !!el.closest('[aria-disabled="true"], [inert]'),
      box: { x: Math.round(r.x), y: Math.round(r.y + scrollY), w: Math.round(r.width), h: Math.round(r.height) },
    });
  }
  const forms: RawForm[] = [];
  for (const form of Array.from(document.querySelectorAll("form"))) {
    if (!visible(form)) continue;
    const fields: RawField[] = [];
    for (const el of Array.from(form.querySelectorAll("input, select, textarea"))) {
      const i = el as HTMLInputElement;
      const type = (el.tagName === "INPUT" ? i.type || "text" : el.tagName.toLowerCase()).toLowerCase();
      if (["hidden", "submit", "button", "reset", "image"].includes(type)) continue;
      if (!visible(el) && type !== "checkbox" && type !== "radio") continue;
      fields.push({
        id: idOf(el),
        label: labelOf(el),
        type,
        required: i.required || el.getAttribute("aria-required") === "true",
        name: i.name || "",
        placeholder: el.getAttribute("placeholder") || "",
        min: el.getAttribute("min") || "",
        max: el.getAttribute("max") || "",
        maxLength: i.maxLength > 0 ? i.maxLength : -1,
        pattern: el.getAttribute("pattern") || "",
        autocomplete: el.getAttribute("autocomplete") || "",
        options: el.tagName === "SELECT" ? Array.from((el as HTMLSelectElement).options).map((o) => o.value) : [],
        editable: !(el.matches(":disabled") || i.readOnly || !!el.closest('[inert], [aria-disabled="true"]')),
      });
    }
    const sub = form.querySelector('button:not([type]), button[type=submit], input[type=submit], input[type=image]');
    forms.push({
      id: idOf(form),
      method: methodOf(form),
      action: form.action || location.href,
      fields,
      submitId: sub ? idOf(sub) : "",
      heading: clean((form.querySelector("h1,h2,h3,legend") || form.closest("section,main,body")?.querySelector("h1,h2") || { textContent: "" }).textContent, 80),
    });
  }
  const errors: string[] = [];
  for (const el of Array.from(document.querySelectorAll('[role=alert], [aria-live=assertive], .error, .errors, .invalid-feedback, .field-error, .alert-danger, .text-danger, [aria-invalid="true"]'))) {
    if (!visible(el)) continue;
    const t = clean((el as HTMLElement).innerText || el.getAttribute("aria-label") || (el.getAttribute("aria-invalid") ? "invalid field " + labelOf(el) : ""), 160);
    if (t && !errors.includes(t)) errors.push(t);
  }
  const links: RawPage["links"] = [];
  for (const a of Array.from(document.querySelectorAll("a[href], area[href]"))) {
    if (links.length >= 400) break;
    links.push({ href: (a as HTMLAnchorElement).href, text: clean((a as HTMLElement).innerText || a.getAttribute("aria-label") || a.getAttribute("title") || "", 60) });
  }
  return {
    url: location.href,
    title: document.title,
    text: ((document.body && document.body.innerText) || "").replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").slice(0, 6000),
    controls,
    forms,
    errors,
    links,
    mutations: st.mut,
  };
}
