// Risky-control detection: decides from a control's text, ARIA, attributes and surrounding context whether pressing
// it could delete, pay, send, order, sign out, change security or submit data, and whether the safety level allows it.
import type { SafetyLevel } from "../shared/types.ts";

export type RiskCategory = "delete" | "payment" | "order" | "send" | "signout" | "security" | "submit";

export type ControlFacts = {
  tag: string; // lower-case tag name
  text: string; // visible text
  ariaLabel?: string;
  title?: string;
  name?: string;
  id?: string;
  value?: string;
  href?: string;
  inputType?: string; // type attribute for inputs/buttons
  /** Text around the control: its form's action/id/heading, an enclosing dialog's title, the nearest heading. */
  context?: string;
  /** The enclosing form's method ("get"/"post"), when the control would submit a form. */
  formMethod?: string;
  /** True when this control submits its form (submit button, input type=submit, image). */
  submits?: boolean;
};

const RULES: [RiskCategory, RegExp][] = [
  ["delete", /\b(delete|remove|destroy|erase|purge|wipe|discard|trash|drop|terminate|deactivate|close (my )?account|cancel (my )?(account|subscription|membership|order|plan)|unsubscribe|revoke|archive|reset (all|data|everything))\b/i],
  ["payment", /\b(pay|payment|checkout|check out|purchase|buy|place order|subscribe now|upgrade|billing|charge|refund|donate|add card|credit card|top ?up|transfer (money|funds)|send money|withdraw)\b/i],
  ["order", /\b(place (the )?order|submit order|confirm (order|purchase|booking)|book now|complete (order|purchase|booking)|order now)\b/i],
  ["send", /\b(send|email (them|all|users)|invite|notify|broadcast|publish|post (it|now|message)?|share|tweet|submit (for review|application|request))\b/i],
  ["signout", /\b(sign ?out|log ?out|logoff|log off|end session|disconnect)\b/i],
  ["security", /\b(change|reset|update|forgot) (your |my )?(password|passcode|pin|email|e-mail)\b|\b(two[- ]factor|2fa|mfa|security key|api key|access token|regenerate|rotate (key|secret|token)|permissions?|role|transfer ownership|make (owner|admin))\b/i],
];

const HREF_RULES: [RiskCategory, RegExp][] = [
  ["signout", /(^|[/?&=_-])(logout|log-out|signout|sign-out|sign_out|logoff)\b/i],
  ["delete", /(^|[/?&=_-])(delete|remove|destroy|unsubscribe)\b/i],
  ["payment", /(^|[/?&=_-])(checkout|payment|pay|billing|purchase)\b/i],
];

/** Every risk category the control's own words or href suggest. Context words count for destructive categories only. */
export function riskCategories(f: ControlFacts): RiskCategory[] {
  const own = [f.text, f.ariaLabel, f.title, f.name, f.id, f.value].filter(Boolean).join(" ").replace(/\s+/g, " ").trim();
  const out = new Set<RiskCategory>();
  for (const [cat, re] of RULES) if (re.test(own)) out.add(cat);
  if (f.href) for (const [cat, re] of HREF_RULES) if (re.test(f.href)) out.add(cat);
  // A generic "OK"/"Yes"/"Confirm"/"Continue" inside a dialog or form about deleting or paying inherits that risk.
  const generic = /^(ok|okay|yes|confirm|continue|proceed|i understand|do it|go|submit|save|apply|done)?$/i.test(own) || f.submits;
  if (generic && f.context) {
    for (const cat of ["delete", "payment", "order", "security", "signout"] as RiskCategory[]) {
      const re = RULES.find(([c]) => c === cat)![1];
      if (re.test(f.context)) out.add(cat);
    }
  }
  if (f.submits && (f.formMethod ?? "get").toLowerCase() !== "get") out.add("submit");
  if (f.inputType === "file") out.add("send");
  return [...out];
}

/** Categories each safety level refuses to press. "full" (dedicated test environments) allows everything. */
export function blockedCategories(level: SafetyLevel): RiskCategory[] {
  if (level === "safe") return ["delete", "payment", "order", "send", "signout", "security", "submit"];
  if (level === "standard") return ["delete", "payment", "order", "signout", "security"];
  return [];
}

export function isRisky(f: ControlFacts, level: SafetyLevel): { risky: boolean; reasons: RiskCategory[] } {
  const cats = riskCategories(f);
  const blocked = blockedCategories(level);
  const reasons = cats.filter((c) => blocked.includes(c));
  return { risky: reasons.length > 0, reasons };
}

const PAYMENT_PATH = /(pay|payment|checkout|billing|charge|invoice|card|purchase|order|subscription|refund|wallet|transfer)/i;

/** Whether the API mode may replay a request with this method to this URL at this safety level. */
export function canReplay(method: string, url: string, level: SafetyLevel): boolean {
  const m = method.toUpperCase();
  if (level === "full") return true;
  if (m === "GET" || m === "HEAD" || m === "OPTIONS") return true;
  if (level === "safe") return false;
  if (m === "DELETE") return false;
  let path = url;
  try {
    path = new URL(url).pathname;
  } catch {
    /* keep raw */
  }
  if (PAYMENT_PATH.test(path)) return false;
  if (/(logout|signout|delete|remove|destroy|password|token|mfa|2fa)/i.test(path)) return false;
  return ["POST", "PUT", "PATCH"].includes(m);
}

/** Whether a form with this method may actually be submitted at this level (safe: GET forms only). */
export function canSubmitForm(method: string, level: SafetyLevel): boolean {
  return level !== "safe" || (method || "get").toLowerCase() === "get";
}
