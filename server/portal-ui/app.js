// SpiderNetra Operations Portal web app. No framework, no build step. All page content is built with DOM nodes and
// text nodes (never HTML strings), so data from the API cannot inject markup. Every action calls the API, which
// enforces permissions; hiding a control here is only a convenience.

const app = document.getElementById("app");
const dialog = document.getElementById("dialog");
const state = { me: null };

// ---------------------------------------------------------------- DOM and API helpers

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs ?? {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    // Through the CSSOM: the page's Content-Security-Policy blocks inline style attributes.
    else if (k === "style") el.style.cssText = v;
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, String(v));
  }
  const add = (c) => {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) return c.forEach(add);
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  };
  kids.forEach(add);
  return el;
}

class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function api(path, { method = "GET", body } = {}) {
  const headers = { Accept: "application/json" };
  if (method !== "GET") Object.assign(headers, { "Content-Type": "application/json", "X-SN-CSRF": "1" });
  const r = await fetch(path, { method, headers, body: body === undefined ? (method === "GET" ? undefined : "{}") : JSON.stringify(body), credentials: "same-origin" });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 401 && !path.startsWith("/api/v1/auth/login") && !path.startsWith("/api/v1/invitations")) {
      state.me = null;
      location.hash = "#/login";
    }
    throw new ApiError(r.status, data.error?.code ?? "error", data.error?.message ?? `request failed (${r.status})`);
  }
  return data;
}

const fmtDate = (s) => (s ? new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "–");
const fmtDay = (s) => (s ? new Date(s).toLocaleDateString(undefined, { dateStyle: "medium" }) : "–");
const fmtNum = (n) => Number(n ?? 0).toLocaleString();
const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== "")).toString();

const PILL = {
  active: "ok", completed: "ok", trialing: "info", running: "info", accepted: "ok", consumed: "ok",
  suspended: "bad", failed: "bad", blocked: "bad", expired: "bad", cancelled: "warn", interrupted: "warn", disabled: "bad", revoked: "bad",
  past_due: "warn", grace: "warn", pending: "info", none: "", denied: "bad", failure: "bad", success: "ok",
};
const pill = (s, label) => h("span", { class: `pill ${PILL[s] ?? ""}` }, label ?? String(s ?? "–").replace(/_/g, " "));

/**
 * Splits a long list into pages in the browser: renders the first page with Previous/Next and a page-size choice,
 * and re-renders only the list on change. Short lists (one page) get no controls.
 */
function paged(items, render, opts = {}) {
  const sizes = opts.sizes ?? [25, 50, 100];
  let size = sizes[0];
  let page = 0;
  const body = h("div", {});
  const bar = h("div", { class: "pager", role: "navigation", "aria-label": opts.label ?? "Pages" });
  const draw = () => {
    const pages = Math.max(1, Math.ceil(items.length / size));
    page = Math.min(page, pages - 1);
    body.replaceChildren(...[render(items.slice(page * size, page * size + size))].flat(Infinity));
    const prev = h("button", { class: "btn btn-sm", type: "button", disabled: page === 0, onclick: () => ((page -= 1), draw()) }, "Previous");
    const next = h("button", { class: "btn btn-sm", type: "button", disabled: page >= pages - 1, onclick: () => ((page += 1), draw()) }, "Next");
    const per = h("select", { "aria-label": "Rows per page", onchange: (e) => ((size = Number(e.target.value)), (page = 0), draw()) }, sizes.map((n) => h("option", { value: n, selected: n === size }, `${n} per page`)));
    bar.replaceChildren(`${page * size + 1}–${Math.min(items.length, page * size + size)} of ${fmtNum(items.length)}`, h("span", { class: "muted" }, ` · page ${page + 1} of ${pages}`), per, prev, next);
  };
  if (items.length <= sizes[0]) return render(items);
  draw();
  return h("div", {}, body, bar);
}

function table(cols, rows, empty = "Nothing here yet.") {
  if (!rows.length) return h("div", { class: "table-wrap" }, h("div", { class: "empty" }, empty));
  const head = h("thead", {}, h("tr", {}, cols.map((c) => h("th", { class: c.num ? "num" : null, scope: "col" }, c.label))));
  return paged(rows, (slice) => h("div", { class: "table-wrap" }, h("table", {}, head.cloneNode(true), h("tbody", {}, slice.map((r) => h("tr", {}, cols.map((c) => h("td", { class: c.num ? "num" : null }, c.cell(r)))))))), { label: "Table pages" });
}

function kpi(label, value, def, note) {
  return h("div", { class: "kpi", title: def ?? null }, h("div", { class: "k" }, h("span", {}, label)), h("div", { class: "v" }, value), note ? h("div", { class: "d" }, note) : null);
}

function copyBox(value) {
  const btn = h("button", { class: "btn btn-sm", type: "button", onclick: async () => { await navigator.clipboard?.writeText(value).catch(() => {}); btn.textContent = "Copied"; } }, "Copy");
  return h("div", { class: "secret" }, h("code", {}, value), btn);
}

function flash(kind, text) {
  const b = h("div", { class: `banner ${kind}`, role: kind === "bad" ? "alert" : "status" }, text);
  document.querySelector(".main")?.prepend(b);
  setTimeout(() => b.remove(), 6000);
}

/** A form in a native <dialog>. `submit` gets the values and may throw ApiError (shown in the dialog). */
function ask({ title, intro, fields, submitLabel = "Save", danger = false, submit }) {
  return new Promise((resolve) => {
    const err = h("p", { class: "error", role: "alert" });
    const inputs = {};
    const body = fields.map((f) => {
      const id = `f-${f.name}`;
      let input;
      if (f.type === "select") input = h("select", { id, name: f.name }, f.options.map((o) => h("option", { value: o.value, selected: o.value === f.value }, o.label)));
      else if (f.type === "checkbox") input = h("input", { id, name: f.name, type: "checkbox", checked: !!f.value });
      else if (f.type === "textarea") input = h("textarea", { id, name: f.name, rows: 3, required: f.required }, f.value ?? "");
      else input = h("input", { id, name: f.name, type: f.type ?? "text", value: f.value ?? "", required: f.required, placeholder: f.placeholder, autocomplete: f.autocomplete ?? "off", min: f.min, step: f.step });
      inputs[f.name] = { el: input, f };
      if (f.type === "checkbox") return h("div", { class: "field" }, h("label", { class: "check", for: id }, input, f.label), f.hint ? h("span", { class: "hint" }, f.hint) : null);
      return h("div", { class: "field" }, h("label", { for: id }, f.label), input, f.hint ? h("span", { class: "hint" }, f.hint) : null);
    });
    const done = (v) => {
      dialog.close();
      resolve(v);
    };
    const form = h("form", { method: "dialog", novalidate: true },
      h("h2", { id: "dialog-title" }, title),
      intro ? h("p", { class: "muted small" }, intro) : null,
      body,
      err,
      h("div", { class: "row-actions" }, h("button", { class: "btn", type: "button", onclick: () => done(null) }, "Cancel"), h("button", { class: `btn ${danger ? "btn-danger" : "btn-primary"}`, type: "submit" }, submitLabel)),
    );
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const values = {};
      for (const [k, { el, f }] of Object.entries(inputs)) {
        const v = f.type === "checkbox" ? el.checked : f.type === "number" ? (el.value === "" ? null : Number(el.value)) : el.value.trim();
        if (f.required && (v === "" || v === null)) {
          err.textContent = `${f.label} is required.`;
          el.focus();
          return;
        }
        values[k] = v;
      }
      try {
        const out = await submit(values);
        done(out ?? true);
      } catch (x) {
        err.textContent = x.message;
      }
    });
    dialog.replaceChildren(form);
    dialog.showModal();
    form.querySelector("input, select, textarea")?.focus();
  });
}

function showSecret(title, intro, value) {
  return new Promise((resolve) => {
    const form = h("form", { method: "dialog" }, h("h2", { id: "dialog-title" }, title), h("p", { class: "small" }, intro), copyBox(value), h("div", { class: "row-actions" }, h("button", { class: "btn btn-primary", type: "submit" }, "Done")));
    form.addEventListener("submit", () => resolve());
    dialog.replaceChildren(form);
    dialog.showModal();
  });
}

const reasonField = { name: "reason", label: "Reason", type: "textarea", required: true, hint: "Recorded in the audit log." };

// ---------------------------------------------------------------- shell

const PLATFORM_NAV = [
  ["overview", "Overview", "platform.organizations.read"],
  ["organizations", "Organizations", "platform.organizations.read"],
  ["users", "Users", "platform.users.read"],
  ["plans", "Plans", "platform.organizations.read"],
  ["payments", "Payments", "platform.usage.read"],
  ["assessments", "Assessments", "platform.assessments.read"],
  ["email", "Email (SMTP)", "platform.settings.read"],
  ["audit", "Audit log", "platform.audit.read"],
];
const ORG_NAV = [
  ["overview", "Overview", "organizations.read"],
  ["projects", "Projects", "organizations.read"],
  ["assessments", "Assessments", "assessments.read"],
  ["team", "Team", "organizations.read"],
  ["installations", "Extension", "installations.manage"],
  ["usage", "Usage", "usage.read"],
  ["subscription", "Subscription", "subscriptions.read"],
  ["audit", "Audit log", "audit.read"],
];

function shell(ctx, section, content) {
  const me = state.me;
  const options = [];
  if (me.platform) options.push(h("option", { value: "#/admin/overview", selected: ctx.kind === "admin" }, "Platform administration"));
  for (const o of me.organizations) options.push(h("option", { value: `#/org/${o.id}/overview`, selected: ctx.kind === "org" && ctx.org.id === o.id }, `${o.name}${o.status === "suspended" ? " (suspended)" : ""}`));
  const nav = ctx.kind === "admin"
    ? PLATFORM_NAV.filter(([, , p]) => me.platform.permissions.includes(p)).map(([s, label]) => h("a", { href: `#/admin/${s}`, "aria-current": section === s ? "page" : null }, label))
    : ORG_NAV.filter(([, , p]) => ctx.org.permissions.includes(p)).map(([s, label]) => h("a", { href: `#/org/${ctx.org.id}/${s}`, "aria-current": section === s ? "page" : null }, label));
  return h("div", { class: "shell" },
    h("a", { class: "skip", href: "#main" }, "Skip to main content"),
    h("aside", { class: "side" },
      h("div", { class: "brand" }, h("img", { src: "/portal/logo.svg", alt: "" }), h("div", {}, h("b", {}, "SpiderNetra"), h("span", {}, "Operations Portal"))),
      options.length > 1 ? h("div", { class: "ctx" }, h("label", { for: "ctx" }, "Workspace"), h("select", { id: "ctx", onchange: (e) => (location.hash = e.target.value) }, options)) : null,
      h("nav", { class: "nav", "aria-label": "Sections" }, nav),
      h("div", { class: "who" }, h("b", {}, me.user.name), h("span", { class: "muted" }, me.user.email), h("div", {}, ctx.kind === "admin" ? pill("info", me.platform.role.replace(/_/g, " ")) : pill("info", ctx.org.role)), h("p", {}), h("button", { class: "btn btn-sm", onclick: logout }, "Sign out")),
    ),
    h("main", { class: "main", id: "main" }, content),
  );
}

function header(title, sub, actions = []) {
  return h("div", { class: "head" }, h("div", {}, h("h1", {}, title), sub ? h("p", { class: "muted" }, sub) : null), h("div", { class: "actions" }, actions));
}

async function logout() {
  await api("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
  state.me = null;
  location.hash = "#/login";
}

// ---------------------------------------------------------------- auth pages

function loginPage() {
  const err = h("p", { class: "error", role: "alert" });
  const email = h("input", { id: "email", type: "email", autocomplete: "username", required: true });
  const password = h("input", { id: "password", type: "password", autocomplete: "current-password", required: true });
  const form = h("form", { novalidate: true },
    h("div", { class: "field" }, h("label", { for: "email" }, "Email"), email),
    h("div", { class: "field" }, h("label", { for: "password" }, "Password"), password),
    err,
    h("button", { class: "btn btn-primary", type: "submit", style: "width:100%" }, "Sign in"),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    try {
      state.me = await api("/api/v1/auth/login", { method: "POST", body: { email: email.value, password: password.value } });
      location.hash = defaultRoute();
    } catch (x) {
      err.textContent = x.message;
    }
  });
  return h("div", { class: "auth" }, h("div", { class: "card" }, h("div", { class: "brand" }, h("img", { src: "/portal/logo.svg", alt: "" }), h("div", {}, h("b", {}, "SpiderNetra"), h("span", {}, "Operations Portal"))), h("h2", {}, "Sign in"), form, h("p", { class: "small muted", style: "margin-top:12px;text-align:center" }, "New to SpiderNetra? ", h("a", { href: "#/signup" }, "Create an account"), " (includes 1 free scan)")));
}

function signupPage() {
  const err = h("p", { class: "error", role: "alert" });
  const name = h("input", { id: "name", autocomplete: "name", required: true });
  const email = h("input", { id: "email", type: "email", autocomplete: "username", required: true });
  const company = h("input", { id: "company", autocomplete: "organization", maxlength: "120" });
  const password = h("input", { id: "password", type: "password", autocomplete: "new-password", required: true });
  const btn = h("button", { class: "btn btn-primary", type: "submit", style: "width:100%" }, "Create account");
  const form = h("form", { novalidate: true },
    h("div", { class: "field" }, h("label", { for: "name" }, "Your name"), name),
    h("div", { class: "field" }, h("label", { for: "email" }, "Work email"), email),
    h("div", { class: "field" }, h("label", { for: "company" }, "Company ", h("span", { class: "hint" }, "optional")), company),
    h("div", { class: "field" }, h("label", { for: "password" }, "Password"), password, h("span", { class: "hint" }, "At least 12 characters, not only letters or only digits.")),
    err, btn,
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    btn.disabled = true;
    try {
      state.me = await api("/api/v1/auth/register", { method: "POST", body: { name: name.value, email: email.value, password: password.value, company: company.value.trim() || undefined, client: "portal" } });
      location.hash = defaultRoute();
    } catch (x) {
      err.textContent = x.message;
      btn.disabled = false;
    }
  });
  return h("div", { class: "auth" }, h("div", { class: "card" }, h("div", { class: "brand" }, h("img", { src: "/portal/logo.svg", alt: "" }), h("div", {}, h("b", {}, "SpiderNetra"), h("span", {}, "Create your account"))), h("h2", {}, "Sign up"), h("p", { class: "small muted" }, "The same account works in the SpiderNetra extension. Your first URL scan is free."), form, h("p", { class: "small muted", style: "margin-top:12px;text-align:center" }, "Already have an account? ", h("a", { href: "#/login" }, "Sign in"))));
}

function resetPage(token) {
  const err = h("p", { class: "error", role: "alert" });
  const password = h("input", { id: "password", type: "password", autocomplete: "new-password", required: true });
  const form = h("form", { novalidate: true }, h("div", { class: "field" }, h("label", { for: "password" }, "New password"), password, h("span", { class: "hint" }, "At least 12 characters, not only letters or only digits.")), err, h("button", { class: "btn btn-primary", type: "submit", style: "width:100%" }, "Set new password"));
  const card = h("div", { class: "card" }, h("div", { class: "brand" }, h("img", { src: "/portal/logo.svg", alt: "" }), h("div", {}, h("b", {}, "SpiderNetra"), h("span", {}, "Reset password"))), h("h2", {}, "Choose a new password"), form);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    try {
      await api("/api/v1/auth/password-reset/complete", { method: "POST", body: { token, password: password.value } });
      history.replaceState(null, "", "#/login");
      card.replaceChildren(h("h2", {}, "Password changed"), h("p", {}, "You were signed out everywhere. Sign in with your new password in the portal or the extension."), h("a", { class: "btn btn-primary", href: "#/login" }, "Sign in"));
    } catch (x) {
      err.textContent = x.message;
    }
  });
  return h("div", { class: "auth" }, card);
}

async function acceptPage(token) {
  let info;
  try {
    info = await api("/api/v1/invitations/inspect", { method: "POST", body: { token } });
  } catch (x) {
    return h("div", { class: "auth" }, h("div", { class: "card" }, h("h2", {}, "Invitation"), h("div", { class: "banner bad" }, x.message), h("a", { href: "#/login" }, "Go to sign in")));
  }
  const err = h("p", { class: "error", role: "alert" });
  const name = h("input", { id: "name", autocomplete: "name", required: true });
  const password = h("input", { id: "pw", type: "password", autocomplete: info.existingUser ? "current-password" : "new-password", required: true });
  const form = h("form", { novalidate: true },
    info.existingUser ? null : h("div", { class: "field" }, h("label", { for: "name" }, "Your name"), name),
    h("div", { class: "field" }, h("label", { for: "pw" }, info.existingUser ? "Your password" : "Choose a password"), password, info.existingUser ? null : h("span", { class: "hint" }, "At least 12 characters, not only letters or only digits.")),
    err,
    h("button", { class: "btn btn-primary", type: "submit", style: "width:100%" }, "Accept invitation"),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    try {
      state.me = await api("/api/v1/invitations/accept", { method: "POST", body: { token, name: name.value, password: password.value } });
      history.replaceState(null, "", "#/");
      location.hash = defaultRoute();
    } catch (x) {
      err.textContent = x.message;
    }
  });
  return h("div", { class: "auth" }, h("div", { class: "card" },
    h("div", { class: "brand" }, h("img", { src: "/portal/logo.svg", alt: "" }), h("div", {}, h("b", {}, "SpiderNetra"), h("span", {}, "Operations Portal"))),
    h("h2", {}, `Join ${info.orgName}`),
    h("dl", { class: "kv small", style: "margin-bottom:12px" }, h("dt", {}, "Email"), h("dd", {}, info.email), h("dt", {}, "Role"), h("dd", {}, info.role)),
    form,
  ));
}

// ---------------------------------------------------------------- charts

/** Every day from `from` to `to` (YYYY-MM-DD, UTC), with the rows' values and zeros for days without any. */
function fillDays(rows, from, to) {
  const byDay = new Map(rows.map((r) => [r.day, r]));
  const out = [];
  for (let t = Date.parse(`${from}T00:00:00Z`); t <= Date.parse(`${to}T00:00:00Z`) && out.length < 400; t += 86_400_000) {
    const day = new Date(t).toISOString().slice(0, 10);
    out.push(byDay.get(day) ?? { day });
  }
  return out;
}

function stackedBars(rows, series, label, range) {
  if (range) rows = fillDays(rows, range.from, range.to);
  const max = Math.max(1, ...rows.map((r) => series.reduce((a, s) => a + Number(r[s.key] ?? 0), 0)));
  if (!rows.length) return h("div", { class: "empty" }, "No data in this period.");
  return h("div", {},
    h("div", { class: "bars", role: "img", "aria-label": label }, rows.map((r) => h("div", { class: "bar", title: `${r.day}: ${series.map((s) => `${s.label} ${r[s.key] ?? 0}`).join(", ")}`, style: `height:100%` }, series.map((s) => h("div", { class: `seg ${s.cls}`, style: `height:${(Number(r[s.key] ?? 0) / max) * 100}%` }))))),
    h("div", { class: "axis" }, h("span", {}, rows[0].day), h("span", {}, rows[rows.length - 1].day)),
    h("div", { class: "legend" }, series.map((s) => h("span", {}, h("i", { class: `seg ${s.cls}` }), s.label))),
  );
}

function hbars(entries, cls = () => "") {
  const max = Math.max(1, ...entries.map(([, v]) => Number(v)));
  if (!entries.length) return h("div", { class: "empty" }, "No data.");
  return h("div", { class: "hbars" }, entries.map(([k, v]) => h("div", { class: "hbar" }, h("span", {}, k), h("div", { class: "track", role: "img", "aria-label": `${k}: ${v}` }, h("div", { class: `fill ${cls(k)}`, style: `width:${(Number(v) / max) * 100}%` })), h("span", { class: "num" }, fmtNum(v)))));
}

function quotaMeter(a) {
  const pct = a.limit ? Math.min(100, Math.round((a.used / a.limit) * 100)) : 100;
  return h("div", {},
    h("div", { class: "small" }, h("b", {}, `${fmtNum(a.used)} of ${fmtNum(a.limit)} ${a.expiresAt ? "scans" : "assessments"} used`), a.extra ? h("span", { class: "muted" }, ` (includes ${a.extra} from an override)`) : null),
    h("div", { class: `meter ${pct >= 100 ? "bad" : pct >= 85 ? "warn" : ""}`, role: "meter", "aria-valuemin": 0, "aria-valuemax": a.limit, "aria-valuenow": a.used, "aria-label": "Assessment quota" }, h("div", { style: `width:${pct}%` })),
    h("div", { class: "small muted" }, `${fmtNum(a.remaining)} left · ${a.running} running (max ${a.maxConcurrent} at once) · ${a.expiresAt ? "valid until" : "resets"} ${fmtDay(a.resetsAt)}`),
  );
}

const SEV = ["critical", "major", "minor", "info"];
const sevCounts = (f) => h("span", {}, SEV.map((s, i) => [i ? " " : null, h("span", { class: f[s] ? `sev sev-${s}` : "muted", title: s }, f[s] ?? 0)]));
const fmtDuration = (a) => (a.status === "blocked" || a.durationSeconds === null ? "–" : a.durationSeconds < 60 ? `${a.durationSeconds} s` : `${Math.round(a.durationSeconds / 60)} min`);

// ---------------------------------------------------------------- platform admin pages

async function adminOverview(params) {
  const days = Number(params.get("days")) || 30;
  const o = await api(`/api/v1/admin/overview?days=${days}`);
  const m = o.metrics;
  const d = o.definitions;
  const range = { from: new Date(Date.parse(o.generatedAt) - (days - 1) * 86_400_000).toISOString().slice(0, 10), to: o.generatedAt.slice(0, 10) };
  const pick = h("select", { "aria-label": "Time window", onchange: (e) => (location.hash = `#/admin/overview?days=${e.target.value}`) }, [7, 30, 90, 365].map((n) => h("option", { value: n, selected: n === days }, `Last ${n} days`)));
  return [
    header("Platform overview", `Live figures from the portal database · generated ${fmtDate(o.generatedAt)}`, [pick]),
    h("div", { class: "kpis" },
      kpi("Organizations", fmtNum(m.organizations), d.organizations, `${fmtNum(m.activeOrganizations)} active · ${fmtNum(m.suspendedOrganizations)} suspended`),
      kpi("Active subscriptions", fmtNum(m.activeSubscriptions), d.activeSubscriptions, `${fmtNum(m.trialOrganizations)} on trial`),
      kpi("Expiring in 14 days", fmtNum(m.expiringSubscriptions), d.expiringSubscriptions),
      kpi("Users", fmtNum(m.users), d.users, `${fmtNum(m.activeUsers)} signed in, last ${days} days`),
      kpi("Extension installations", fmtNum(m.installations), d.installations, `${fmtNum(m.activeInstallations)} seen, last ${days} days`),
      kpi("Running assessments", fmtNum(m.runningAssessments), d.runningAssessments),
      kpi(`Assessments in ${o.period}`, fmtNum(m.assessmentsThisPeriod), d.assessmentsThisPeriod, `${fmtNum(m.monthlyActiveOrganizations)} organizations`),
      kpi("Completed", fmtNum(m.completedAssessments), d.completedAssessments, `failed or interrupted: ${fmtNum(m.failedAssessments)}`),
      kpi("Blocked starts", fmtNum(m.blockedStarts), d.blockedStarts),
    ),
    h("h3", {}, "Self-serve customers and revenue"),
    h("div", { class: "kpis" },
      kpi("Sign-ups", fmtNum(m.selfServeSignups), d.selfServeSignups, `last ${days} days`),
      kpi("Free workspaces", fmtNum(m.freeWorkspaces), d.freeWorkspaces),
      kpi("Paid workspaces", fmtNum(m.paidWorkspaces), d.paidWorkspaces),
      kpi("Expired subscriptions", fmtNum(m.expiredSubscriptions), d.expiredSubscriptions),
      kpi("Revenue", o.revenue.length ? o.revenue.map((r) => money(Number(r.amount), r.currency)).join(" + ") : money(0, "INR"), `Verified payments in the last ${days} days.`, `${fmtNum(m.successfulPayments)} payments`),
      kpi("Failed payments", fmtNum(m.failedPayments), d.failedPayments),
      kpi("Scans", fmtNum(m.totalScans), d.totalScans, `last ${days} days`),
      kpi("Near their limit", fmtNum(m.workspacesNearLimit), d.workspacesNearLimit),
    ),
    h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", {}, "Assessments per day"), stackedBars(o.charts.assessmentsByDay, [{ key: "completed", label: "Completed", cls: "c-ok" }, { key: "failed", label: "Failed / interrupted / cancelled", cls: "c-bad" }, { key: "running", label: "Running", cls: "c-run" }], "Assessments per day", range)),
      h("div", { class: "card" }, h("h2", {}, "New organizations per day"), stackedBars(o.charts.newOrganizationsByDay, [{ key: "n", label: "New organizations", cls: "c-brand" }], "New organizations per day", range)),
      h("div", { class: "card" }, h("h2", {}, "Subscriptions by plan"), hbars(Object.entries(o.charts.subscriptionsByPlan))),
      h("div", { class: "card" }, h("h2", {}, `Findings by severity (last ${days} days)`), hbars(SEV.map((s) => [s, o.charts.findingsBySeverity[s]]), (k) => `c-${k}`)),
      h("div", { class: "card" }, h("h2", {}, `Usage by organization (${o.period})`), table([{ label: "Organization", cell: (r) => h("a", { href: `#/admin/organizations/${r.id}` }, r.name) }, { label: "Assessments", num: true, cell: (r) => fmtNum(r.assessments) }], o.charts.usageByOrganization, "No assessments this period.")),
      h("div", { class: "card" }, h("h2", {}, `Scans by plan (last ${days} days)`), hbars(o.charts.scansByPlan.map((r) => [r.plan, r.n]))),
      h("div", { class: "card" }, h("h2", {}, "Workspaces near their scan limit"), table([{ label: "Workspace", cell: (r) => h("a", { href: `#/admin/organizations/${r.orgId}` }, r.name) }, { label: "Plan", cell: (r) => r.plan }, { label: "Used", num: true, cell: (r) => `${fmtNum(r.used)} / ${fmtNum(r.total)}` }], o.nearLimit, "None right now.")),
      h("div", { class: "card" }, h("h2", {}, "Extension versions"), table([{ label: "Version", cell: (r) => h("span", { class: "mono" }, r.version) }, { label: "Installations", num: true, cell: (r) => fmtNum(r.n) }], o.charts.extensionVersions, "No installations registered.")),
    ),
  ];
}

async function adminOrganizations(params) {
  const q = params.get("q") ?? "";
  const status = params.get("status") ?? "";
  const offset = Number(params.get("offset")) || 0;
  const data = await api(`/api/v1/admin/organizations?${qs({ q, status, offset, limit: 25 })}`);
  const canManage = state.me.platform.permissions.includes("platform.organizations.manage");
  const search = h("input", { type: "search", placeholder: "Search by name or id", value: q, "aria-label": "Search organizations" });
  const statusSel = h("select", { "aria-label": "Status" }, [["", "All statuses"], ["active", "Active"], ["suspended", "Suspended"]].map(([v, l]) => h("option", { value: v, selected: v === status }, l)));
  const go = () => (location.hash = `#/admin/organizations?${qs({ q: search.value.trim(), status: statusSel.value })}`);
  search.addEventListener("keydown", (e) => e.key === "Enter" && go());
  statusSel.addEventListener("change", go);
  const create = async () => {
    const plans = await api("/api/v1/admin/plans");
    const out = await ask({
      title: "New organization",
      intro: "Creates the organization with a subscription and an invitation for its owner.",
      fields: [
        { name: "name", label: "Organization name", required: true },
        { name: "ownerEmail", label: "Owner's email", type: "email", required: true },
        { name: "planId", label: "Plan", type: "select", options: plans.filter((p) => p.active).map((p) => ({ value: p.id, label: p.name })) },
        { name: "trial", label: "Start with the plan's free trial", type: "checkbox" },
      ],
      submitLabel: "Create",
      submit: (v) => api("/api/v1/admin/organizations", { method: "POST", body: v }),
    });
    if (out?.ownerInvitation) {
      await showSecret("Owner invitation", out.ownerInvitation.note, location.origin + out.ownerInvitation.acceptPath);
      location.hash = `#/admin/organizations/${out.organization.id}`;
    }
  };
  return [
    header("Organizations", `${fmtNum(data.total)} organizations`, canManage ? [h("button", { class: "btn btn-primary", onclick: create }, "New organization")] : []),
    h("div", { class: "toolbar" }, search, statusSel, h("button", { class: "btn", onclick: go }, "Search")),
    table([
      { label: "Organization", cell: (r) => [h("a", { href: `#/admin/organizations/${r.id}` }, r.name), h("div", { class: "mono muted" }, r.id)] },
      { label: "Owner", cell: (r) => r.owner_email ?? h("span", { class: "muted" }, "invitation pending") },
      { label: "Status", cell: (r) => pill(r.status) },
      { label: "Plan", cell: (r) => r.plan_name ?? "–" },
      { label: "Subscription", cell: (r) => [pill(r.subscription_effective), h("div", { class: "small muted" }, `until ${fmtDay(r.period_end)}`)] },
      { label: "Members", num: true, cell: (r) => r.members },
      { label: "Projects", num: true, cell: (r) => r.projects },
      { label: "Usage this month", num: true, cell: (r) => `${fmtNum(r.used)} / ${fmtNum(r.assessments_per_month)}` },
      { label: "Last activity", cell: (r) => fmtDate(r.last_activity) },
      { label: "Created", cell: (r) => fmtDay(r.created_at) },
    ], data.items, "No organizations match."),
    pager(data.total, offset, 25, (o) => `#/admin/organizations?${qs({ q, status, offset: o })}`),
  ];
}

function pager(total, offset, limit, href) {
  if (total <= limit) return null;
  return h("div", { class: "pager" }, `${offset + 1}–${Math.min(total, offset + limit)} of ${fmtNum(total)}`, offset > 0 ? h("a", { class: "btn btn-sm", href: href(Math.max(0, offset - limit)) }, "Previous") : null, offset + limit < total ? h("a", { class: "btn btn-sm", href: href(offset + limit) }, "Next") : null);
}

/**
 * A tablist with the keyboard behaviour the ARIA pattern asks for: only the selected tab is in the tab order
 * (roving tabindex), and Left/Right/Home/End move between tabs rather than Tab stepping through every one.
 */
function tabs(names, active, onpick) {
  const move = (i) => {
    const next = names[(i + names.length) % names.length][0];
    onpick(next);
    // Keep focus on the tab strip after the re-render the pick triggers.
    queueMicrotask(() => document.querySelector(`[role="tab"][data-key="${CSS.escape(next)}"]`)?.focus());
  };
  const btns = names.map(([k, l], i) =>
    h("button", {
      role: "tab",
      "data-key": k,
      "aria-selected": String(k === active),
      tabindex: k === active ? "0" : "-1",
      onclick: () => onpick(k),
      onkeydown: (e) => {
        const by = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: names.length - 1 }[e.key];
        if (by === undefined) return;
        e.preventDefault();
        move(by);
      },
    }, l),
  );
  return h("div", { class: "tabs", role: "tablist" }, btns);
}

/** Upgrade/downgrade and increase/decrease controls for a workspace's plan (super admin and billing admin). */
function planButtons(orgId, e) {
  const term = e.quotaMode === "term";
  const now = term ? `${e.plan.name}: ${fmtNum(e.assessments.used)} of ${fmtNum(e.assessments.limit)} scans used, valid until ${fmtDay(e.assessments.expiresAt)}` : `${e.plan.name}: ${fmtNum(e.assessments.limit)} assessments a month`;
  const change = h("button", { class: "btn btn-primary", onclick: async () => {
    const plans = (await api("/api/v1/admin/plans")).filter((p) => p.active);
    const rank = (p) => [p.price ?? 0, p.quotaMode === "term" ? p.scanQuota : p.assessmentsPerMonth];
    const cur = rank(e.plan);
    const tag = (p) => {
      if (p.id === e.plan.id) return "current";
      if (p.quotaMode !== e.plan.quotaMode) return p.quotaMode === "term" ? "switch to a scan plan" : "switch to an organization plan";
      const r = rank(p);
      return r[0] > cur[0] || (r[0] === cur[0] && r[1] > cur[1]) ? "↑ upgrade" : "↓ downgrade";
    };
    const label = (p) => `${p.name} – ${p.quotaMode === "term" ? `${fmtNum(p.scanQuota)} scans / ${p.validityDays} days` : `${fmtNum(p.assessmentsPerMonth)} assessments / month`}${p.price ? ` · ${money(p.price, p.currency)}` : ""} (${tag(p)})`;
    const out = await ask({
      title: "Upgrade or downgrade plan",
      intro: `Now: ${now}. The new plan starts today without payment. Audited.`,
      fields: [
        { name: "planId", label: "New plan", type: "select", value: e.plan.id, options: plans.map((p) => ({ value: p.id, label: label(p) })) },
        { name: "carryOver", label: "Keep the unused scans (and remaining paid time)", type: "checkbox", value: true, hint: "Untick for a clean downgrade: the new plan's scans only, starting today." },
        reasonField,
      ],
      submitLabel: "Change plan",
      submit: (v) => api(`/api/v1/admin/organizations/${orgId}/change-plan`, { method: "POST", body: v }),
    });
    if (out?.direction) {
      await route();
      flash("ok", `Plan ${{ same: "renewed", switch: "switched", upgrade: "upgraded", downgrade: "downgraded" }[out.direction]}: now ${out.entitlements.plan.name}.`);
    }
  } }, "Change plan");
  if (!term) return [change];
  const adjust = h("button", { class: "btn", onclick: async () => {
    const out = await ask({
      title: "Increase or decrease the plan",
      intro: `Now: ${now}. Use positive numbers to add, negative to remove. Scans can't go below the ${fmtNum(e.assessments.used)} already used.`,
      fields: [
        { name: "scansDelta", label: "Change in scans (e.g. 50 or -20)", type: "number", value: 0, step: 1 },
        { name: "daysDelta", label: "Change in validity days (e.g. 7 or -3)", type: "number", value: 0, step: 1 },
        reasonField,
      ],
      submitLabel: "Apply",
      submit: (v) => api(`/api/v1/admin/organizations/${orgId}/adjust-plan`, { method: "POST", body: { scansDelta: v.scansDelta ?? 0, daysDelta: v.daysDelta ?? 0, reason: v.reason } }),
    });
    if (out?.assessments) {
      await route();
      flash("ok", `Now ${fmtNum(out.assessments.limit)} scans, valid until ${fmtDay(out.assessments.expiresAt)}.`);
    }
  } }, "Increase / decrease");
  return [change, adjust];
}

async function adminOrganization(id, params) {
  const d = await api(`/api/v1/admin/organizations/${id}`);
  const perms = state.me.platform.permissions;
  const tab = params.get("tab") ?? "overview";
  const reload = () => route();
  const actions = [];
  if (perms.includes("platform.organizations.manage")) {
    const suspend = d.organization.status === "active";
    actions.push(h("button", { class: `btn ${suspend ? "btn-danger" : ""}`, onclick: async () => {
      if (await ask({ title: suspend ? "Suspend organization" : "Reactivate organization", intro: suspend ? "Members can still read their data, but no changes or new assessments are allowed. Nothing is deleted." : "Restores normal access.", fields: [reasonField], danger: suspend, submitLabel: suspend ? "Suspend" : "Reactivate", submit: (v) => api(`/api/v1/admin/organizations/${id}/status`, { method: "POST", body: { status: suspend ? "suspended" : "active", reason: v.reason } }) })) reload();
    } }, suspend ? "Suspend" : "Reactivate"));
  }
  if (perms.includes("platform.subscriptions.manage")) {
    actions.push(h("button", { class: "btn", onclick: async () => {
      const plans = await api("/api/v1/admin/plans");
      const s = d.subscription;
      if (await ask({ title: "Change subscription", intro: "Manual billing. Running assessments and existing reports are not affected.", fields: [
        { name: "planId", label: "Plan", type: "select", value: s.planId, options: plans.filter((p) => p.active).map((p) => ({ value: p.id, label: p.name })) },
        { name: "status", label: "Status", type: "select", value: s.status, options: ["trialing", "active", "past_due", "cancelled"].map((x) => ({ value: x, label: x.replace("_", " ") })) },
        { name: "periodEnd", label: "Period ends", type: "date", value: s.periodEnd.slice(0, 10) },
        { name: "graceDays", label: "Grace days after the period ends", type: "number", value: s.graceDays, min: 0 },
        reasonField,
      ], submit: (v) => api(`/api/v1/admin/organizations/${id}/subscription`, { method: "POST", body: { ...v, periodEnd: new Date(`${v.periodEnd}T23:59:59Z`).toISOString() } }) })) reload();
    } }, "Change subscription"));
  }
  if (perms.includes("platform.quota.override")) {
    actions.push(h("button", { class: "btn", onclick: async () => {
      if (await ask({ title: "Quota override", intro: "Adds extra assessments until the expiry date. Audited.", fields: [
        { name: "extraAssessments", label: "Extra assessments", type: "number", required: true, min: 1 },
        { name: "expiresAt", label: "Expires on", type: "date", required: true },
        reasonField,
      ], submit: (v) => api(`/api/v1/admin/organizations/${id}/quota-overrides`, { method: "POST", body: { ...v, expiresAt: new Date(`${v.expiresAt}T23:59:59Z`).toISOString() } }) })) reload();
    } }, "Quota override"));
  }
  if (perms.includes("platform.subscriptions.manage")) actions.unshift(...planButtons(id, d.entitlements));
  const pick = (k) => (location.hash = `#/admin/organizations/${id}?tab=${k}`);
  const body = {
    overview: () => orgOverviewBody(d),
    members: () => [h("h3", {}, "Members"), membersTable(d.members, null), h("h3", {}, "Invitations"), invitationsTable(d.invitations, null)],
    projects: () => projectsBody(d.projects, null),
    usage: () => usageBody(d.usage),
    installations: () => installationsTable(d.installations, null),
    audit: () => (d.audit ? auditTable(d.audit) : h("div", { class: "banner info" }, "Your role cannot read audit records.")),
  }[tab]?.() ?? null;
  return [
    h("div", { class: "crumbs" }, h("a", { href: "#/admin/organizations" }, "Organizations"), " / ", d.organization.name),
    header(d.organization.name, null, actions),
    h("p", {}, pill(d.organization.status), " ", h("span", { class: "mono muted" }, d.organization.id)),
    tabs([["overview", "Overview"], ["members", `Members (${d.members.length})`], ["projects", `Projects (${d.projects.length})`], ["usage", "Usage"], ["installations", `Extension (${d.installations.length})`], ["audit", "Audit"]], tab, pick),
    body,
  ];
}

function orgOverviewBody(d) {
  const e = d.entitlements;
  const c = d.counts;
  return [
    e.blockedBy.length ? h("div", { class: "banner warn" }, `New assessments are blocked: ${e.blockedBy.map((b) => b.replace(/_/g, " ")).join(", ")}.`) : null,
    h("div", { class: "kpis" }, kpi("Members", fmtNum(c.members)), kpi("Projects", fmtNum(c.projects)), kpi("Extension installations", fmtNum(c.installations)), kpi("Running assessments", fmtNum(c.running))),
    h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", {}, "Subscription"), d.subscription ? h("dl", { class: "kv" },
        h("dt", {}, "Plan"), h("dd", {}, d.subscription.planName),
        h("dt", {}, "Status"), h("dd", {}, pill(d.subscription.effectiveStatus)),
        h("dt", {}, "Period"), h("dd", {}, `${fmtDay(d.subscription.periodStart)} – ${fmtDay(d.subscription.periodEnd)}`),
        h("dt", {}, "Grace"), h("dd", {}, `${d.subscription.graceDays} days`),
        h("dt", {}, "Billing"), h("dd", {}, d.subscription.billing === "manual" ? "Manual (no payment provider configured)" : d.subscription.billing),
      ) : h("p", { class: "muted" }, "No subscription."), h("h3", {}, "Quota"), quotaMeter(e.assessments)),
      h("div", { class: "card" }, h("h2", {}, "Findings reported (all time)"), hbars(SEV.map((s) => [s, c[s]]), (k) => `c-${k}`), h("h3", {}, "Plan includes"), h("p", { class: "small" }, e.plan.modules.join(", "))),
    ),
    h("h3", {}, "Recent assessments"),
    assessmentsTable(d.recentAssessments, null),
  ];
}

const money = (minor, currency = "INR") => (minor === null || minor === undefined ? "–" : new Intl.NumberFormat(currency === "INR" ? "en-IN" : undefined, { style: "currency", currency }).format(minor / 100));
const INTERVAL = { one_time: "one-time", week: "week", month: "month", year: "year", custom: "custom" };

async function adminUsers(params) {
  const f = { q: params.get("q") ?? "", plan: params.get("plan") ?? "", subscription: params.get("subscription") ?? "", source: params.get("source") ?? "", nearLimit: params.get("nearLimit") ?? "" };
  const offset = Number(params.get("offset")) || 0;
  const [data, plans] = await Promise.all([api(`/api/v1/admin/users?${qs({ ...f, offset, limit: 25 })}`), api("/api/v1/admin/plans")]);
  const search = h("input", { type: "search", placeholder: "Search name or email", value: f.q, "aria-label": "Search users" });
  const planSel = h("select", { "aria-label": "Plan" }, [h("option", { value: "" }, "All plans"), ...plans.map((p) => h("option", { value: p.id, selected: p.id === f.plan }, p.name))]);
  const subSel = h("select", { "aria-label": "Subscription" }, [["", "Any status"], ["active", "Active"], ["trialing", "Trialing"], ["grace", "Grace"], ["expired", "Expired"], ["cancelled", "Cancelled"], ["none", "No workspace"]].map(([v, l]) => h("option", { value: v, selected: v === f.subscription }, l)));
  const srcSel = h("select", { "aria-label": "Sign-up source" }, [["", "Any source"], ["extension", "Extension sign-up"], ["portal", "Portal sign-up"], ["invitation", "Invited"]].map(([v, l]) => h("option", { value: v, selected: v === f.source }, l)));
  const near = h("input", { type: "checkbox", id: "near", checked: f.nearLimit === "1" });
  const go = () => (location.hash = `#/admin/users?${qs({ q: search.value.trim(), plan: planSel.value, subscription: subSel.value, source: srcSel.value, nearLimit: near.checked ? "1" : "" })}`);
  search.addEventListener("keydown", (e) => e.key === "Enter" && go());
  for (const el of [planSel, subSel, srcSel, near]) el.addEventListener("change", go);
  return [
    header("Users", `${fmtNum(data.total)} accounts match`),
    h("div", { class: "toolbar" }, search, planSel, subSel, srcSel, h("label", { class: "check small", for: "near" }, near, "80%+ of scans used")),
    table([
      { label: "User", cell: (u) => [h("a", { href: `#/admin/users/${u.id}` }, u.name), h("div", { class: "small muted" }, u.email)] },
      { label: "Plan", cell: (u) => (u.plan ? [u.plan, " ", pill(u.subscription)] : h("span", { class: "muted" }, "no workspace")) },
      { label: "Scans used", num: true, cell: (u) => (u.scansLimit ? `${fmtNum(u.scansUsed)} / ${fmtNum(u.scansLimit)}` : "–") },
      { label: "Plan ends", cell: (u) => (u.expiresAt ? fmtDay(u.expiresAt) : "–") },
      { label: "Source", cell: (u) => u.signup_source },
      { label: "Platform role", cell: (u) => (u.platform_role ? pill("info", u.platform_role.replace(/_/g, " ")) : "–") },
      { label: "Status", cell: (u) => pill(u.status) },
      { label: "Last sign-in", cell: (u) => fmtDate(u.last_login_at) },
      { label: "Registered", cell: (u) => fmtDay(u.created_at) },
    ], data.items, "No users match."),
    pager(data.total, offset, 25, (o) => `#/admin/users?${qs({ ...f, offset: o })}`),
  ];
}

async function adminUser(id, params) {
  const d = await api(`/api/v1/admin/users/${id}`);
  const perms = state.me.platform.permissions;
  const u = d.user;
  const self = u.id === state.me.user.id;
  const tab = params.get("tab") ?? "overview";
  const actions = [];
  if (!self && perms.includes("platform.users.manage")) {
    const disable = u.status === "active";
    actions.push(h("button", { class: `btn ${disable ? "btn-danger" : ""}`, onclick: async () => {
      if (await ask({ title: disable ? `Suspend ${u.email}` : `Reactivate ${u.email}`, intro: disable ? "Signs them out everywhere (portal and extension) and blocks sign-in. Their data and audit history are kept." : "Allows sign-in again.", fields: [reasonField], danger: disable, submitLabel: disable ? "Suspend" : "Reactivate", submit: (v) => api(`/api/v1/admin/users/${u.id}/status`, { method: "POST", body: { status: disable ? "disabled" : "active", reason: v.reason } }) })) route();
    } }, disable ? "Suspend account" : "Reactivate account"));
    actions.push(h("button", { class: "btn", onclick: async () => {
      const out = await ask({ title: `Password reset link for ${u.email}`, intro: "Creates a one-time link valid for 24 hours. Send it to the user yourself (no email service is configured).", fields: [], submitLabel: "Create link", submit: () => api(`/api/v1/admin/users/${u.id}/password-reset`, { method: "POST" }) });
      if (out?.resetPath) await showSecret("Password reset link", out.note, location.origin + out.resetPath);
    } }, "Reset password link"));
  }
  if (d.main && perms.includes("platform.subscriptions.manage")) actions.push(...planButtons(d.main.orgId, d.main.entitlements));
  if (!self && perms.includes("platform.admins.manage")) {
    actions.push(h("button", { class: "btn", onclick: async () => {
      if (await ask({ title: `Platform role for ${u.email}`, intro: "Platform roles give access to this administration area. The user is signed out so the change applies at once.", fields: [
        { name: "role", label: "Platform role", type: "select", value: u.platformRole ?? "", options: [{ value: "", label: "None (customer only)" }, ...["super_admin", "operations_admin", "billing_admin", "security_auditor"].map((r) => ({ value: r, label: r.replace(/_/g, " ") }))] },
        reasonField,
      ], submit: (v) => api(`/api/v1/admin/users/${u.id}/platform-role`, { method: "POST", body: { role: v.role || null, reason: v.reason } }) })) route();
    } }, "Platform role"));
  }
  const e = d.main?.entitlements;
  const pick = (k) => (location.hash = `#/admin/users/${id}?tab=${k}`);
  const body = {
    overview: () => h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", {}, "Profile"), h("dl", { class: "kv" },
        h("dt", {}, "Email"), h("dd", {}, u.email),
        h("dt", {}, "Status"), h("dd", {}, pill(u.status)),
        h("dt", {}, "Registered"), h("dd", {}, `${fmtDate(u.createdAt)} (${u.signupSource})`),
        h("dt", {}, "Company"), h("dd", {}, u.company || "–"),
        h("dt", {}, "Last sign-in"), h("dd", {}, fmtDate(u.lastLoginAt)),
        h("dt", {}, "Platform role"), h("dd", {}, u.platformRole ? u.platformRole.replace(/_/g, " ") : "none"),
        h("dt", {}, "Workspaces"), h("dd", {}, d.workspaces.length ? d.workspaces.map((w, i) => [i ? ", " : null, h("a", { href: `#/admin/organizations/${w.id}` }, w.name), ` (${w.role}${w.personal ? ", personal" : ""})`]) : "none"),
      )),
      h("div", { class: "card" }, h("h2", {}, "Plan and scans"), e ? [
        h("dl", { class: "kv" },
          h("dt", {}, "Plan"), h("dd", {}, e.plan.name),
          h("dt", {}, "Status"), h("dd", {}, pill(e.subscriptionStatus)),
          h("dt", {}, e.quotaMode === "term" ? "Valid until" : "Resets"), h("dd", {}, fmtDate(e.assessments.resetsAt)),
          h("dt", {}, "Billing"), h("dd", {}, d.main.subscription?.billing ?? "–"),
        ),
        h("h3", {}, "Scans"), quotaMeter(e.assessments),
      ] : h("p", { class: "muted" }, "No workspace.")),
    ),
    scans: () => assessmentsTable(d.scans, null),
    payments: () => paymentsTable(d.payments, false),
    audit: () => auditTable(d.audit),
  }[tab]?.();
  return [
    h("div", { class: "crumbs" }, h("a", { href: "#/admin/users" }, "Users"), " / ", u.email),
    header(u.name, u.email, actions),
    tabs([["overview", "Overview"], ["scans", `Scans (${d.scans.length})`], ["payments", `Payments (${d.payments.length})`], ["audit", "Activity"]], tab, pick),
    body,
  ];
}

function paymentsTable(rows, withUser = true) {
  return table([
    { label: "Date", cell: (r) => [fmtDate(r.createdAt), h("div", { class: "mono muted" }, r.id)] },
    withUser ? { label: "Customer", cell: (r) => [h("a", { href: `#/admin/users/${r.userId}` }, r.email), h("div", { class: "small muted" }, r.orgName)] } : null,
    { label: "Plan", cell: (r) => r.plan },
    { label: "Amount", num: true, cell: (r) => money(r.amount, r.currency) },
    { label: "Status", cell: (r) => [pill(r.status === "paid" ? "completed" : r.status === "created" ? "pending" : r.status, r.status === "created" ? "awaiting payment" : r.status), r.failureReason ? h("div", { class: "small muted" }, r.failureReason) : null] },
    { label: "Provider", cell: (r) => [r.provider, h("div", { class: "mono muted" }, r.providerPaymentId ?? r.providerOrderId ?? "")] },
    { label: "Paid", cell: (r) => fmtDate(r.paidAt) },
  ].filter(Boolean), rows, "No payments.");
}

async function adminPayments(params) {
  const status = params.get("status") ?? "";
  const offset = Number(params.get("offset")) || 0;
  const data = await api(`/api/v1/admin/payments?${qs({ status, offset, limit: 25 })}`);
  const sel = h("select", { "aria-label": "Status", onchange: (e) => (location.hash = `#/admin/payments?${qs({ status: e.target.value })}`) }, [["", "All payments"], ["paid", "Paid"], ["created", "Awaiting payment"], ["failed", "Failed"], ["cancelled", "Cancelled"], ["refunded", "Refunded"]].map(([v, l]) => h("option", { value: v, selected: v === status }, l)));
  return [header("Payments", `${fmtNum(data.total)} transactions · plans activate only after the payment is verified by the server`), h("div", { class: "toolbar" }, sel), paymentsTable(data.items), pager(data.total, offset, 25, (o) => `#/admin/payments?${qs({ status, offset: o })}`)];
}

const MODULES_ALL = ["explore", "functional", "ui", "api", "audit", "security", "monkey"];

function planFields(p) {
  const term = !p || p.quotaMode === "term";
  return [
    ...(p ? [] : [{ name: "name", label: "Name", required: true }]),
    { name: "description", label: "Description", value: p?.description ?? "" },
    { name: "quotaMode", label: "Type", type: "select", value: p?.quotaMode ?? "term", options: [{ value: "term", label: "Scan plan: a number of scans valid for N days (self-serve)" }, { value: "monthly", label: "Organization plan: assessments per calendar month" }] },
    { name: "price", label: `Price in ${p?.currency ?? "INR"} (empty: not set)`, type: "number", value: p ? (p.price === null ? "" : p.price / 100) : "", step: "0.01", min: 0 },
    { name: "currency", label: "Currency (3 letters)", value: p?.currency ?? "INR" },
    { name: "billingInterval", label: "Billing interval", type: "select", value: p?.billingInterval ?? "month", options: Object.entries(INTERVAL).map(([v, l]) => ({ value: v, label: l })) },
    { name: "validityDays", label: "Validity (days) – scan plans", type: "number", value: p?.validityDays ?? 30, min: 1 },
    { name: "scanQuota", label: "Scans included – scan plans", type: "number", value: p?.scanQuota ?? 0, min: 0 },
    { name: "assessmentsPerMonth", label: "Assessments per month – organization plans", type: "number", value: p?.assessmentsPerMonth ?? 0, min: 0 },
    { name: "maxUsers", label: "Members", type: "number", value: p?.maxUsers ?? 1, min: 0 },
    { name: "maxProjects", label: "Projects", type: "number", value: p?.maxProjects ?? 3, min: 0 },
    { name: "maxConcurrent", label: "Scans at once", type: "number", value: p?.maxConcurrent ?? 1, min: 1 },
    { name: "retentionDays", label: "Retention (days)", type: "number", value: p?.retentionDays ?? 90, min: 0 },
    { name: "trialDays", label: "Trial days (organization plans)", type: "number", value: p?.trialDays ?? 0, min: 0 },
    { name: "sort", label: "Display order (lower first)", type: "number", value: p?.sort ?? 100, min: 0 },
    { name: "selfServe", label: "Sold in the extension and portal (self-serve)", type: "checkbox", value: p ? p.selfServe : term },
    { name: "isFree", label: "Free plan (given at sign-up)", type: "checkbox", value: p?.isFree ?? false },
    { name: "carryOver", label: "Renewal: carry unused scans over and extend from the current end date", type: "checkbox", value: p?.carryOver ?? true },
    ...MODULES_ALL.map((m) => ({ name: `m_${m}`, label: `Module: ${m}`, type: "checkbox", value: p ? p.modules.includes(m) : true })),
    { name: "active", label: "Active (available for new subscriptions and purchases)", type: "checkbox", value: p?.active ?? false },
  ];
}

function planBody(v) {
  return {
    ...(v.name ? { name: v.name } : {}),
    description: v.description, quotaMode: v.quotaMode, price: v.price === null ? null : Math.round(v.price * 100), currency: (v.currency || "INR").toUpperCase(), billingInterval: v.billingInterval,
    validityDays: v.validityDays, scanQuota: v.scanQuota, assessmentsPerMonth: v.assessmentsPerMonth, maxUsers: v.maxUsers, maxProjects: v.maxProjects, maxConcurrent: v.maxConcurrent, retentionDays: v.retentionDays, trialDays: v.trialDays, sort: v.sort,
    selfServe: v.selfServe, isFree: v.isFree, carryOver: v.carryOver, active: v.active, modules: MODULES_ALL.filter((m) => v[`m_${m}`]),
  };
}

async function adminPlans() {
  const plans = await api("/api/v1/admin/plans");
  const canEdit = state.me.platform.permissions.includes("platform.plans.manage");
  const edit = async (p) => {
    if (await ask({ title: `Edit ${p.name}`, intro: `Version ${p.version}. Saving creates version ${p.version + 1} and is audited. Customers who already bought a scan plan keep what they bought; changes apply to new purchases.`, fields: planFields(p), submit: (v) => api(`/api/v1/admin/plans/${p.id}`, { method: "PATCH", body: planBody(v) }) })) route();
  };
  const create = async () => {
    if (await ask({ title: "New plan", intro: "New plans are created inactive unless you tick Active, so a half-configured plan is never sold.", fields: planFields(null), submitLabel: "Create", submit: (v) => api("/api/v1/admin/plans", { method: "POST", body: planBody(v) }) })) route();
  };
  const term = plans.filter((p) => p.quotaMode === "term");
  const monthly = plans.filter((p) => p.quotaMode !== "term");
  const editCell = { label: "", cell: (p) => (canEdit ? h("button", { class: "btn btn-sm", onclick: () => edit(p) }, "Edit") : null) };
  return [
    header("Plans", "Prices, validity and limits are read by the extension and the portal from here; nothing is hard-coded.", canEdit ? [h("button", { class: "btn btn-primary", onclick: create }, "New plan")] : []),
    h("h3", {}, "Scan plans (self-serve)"),
    table([
      { label: "Plan", cell: (p) => [h("b", {}, p.name), " ", p.active ? null : pill("cancelled", "inactive"), p.selfServe ? null : pill("info", "not sold"), h("div", { class: "small muted" }, p.description)] },
      { label: "Price", num: true, cell: (p) => (p.isFree ? "Free" : p.price === null ? h("span", { class: "muted" }, "not set") : `${money(p.price, p.currency)} / ${INTERVAL[p.billingInterval] ?? p.billingInterval}`) },
      { label: "Validity", num: true, cell: (p) => `${fmtNum(p.validityDays)} days` },
      { label: "Scans", num: true, cell: (p) => fmtNum(p.scanQuota) },
      { label: "Renewal", cell: (p) => (p.carryOver ? "carry over" : "replace") },
      { label: "Subscribers", num: true, cell: (p) => p.subscribers },
      { label: "Version", num: true, cell: (p) => p.version },
      editCell,
    ], term, "No scan plans."),
    h("h3", {}, "Organization plans (manual billing)"),
    table([
      { label: "Plan", cell: (p) => [h("b", {}, p.name), " ", p.active ? null : pill("cancelled", "inactive"), h("div", { class: "small muted" }, p.description)] },
      { label: "Price", num: true, cell: (p) => (p.price === null ? h("span", { class: "muted" }, "not set") : `${money(p.price, p.currency)} / ${INTERVAL[p.billingInterval] ?? p.billingInterval}`) },
      { label: "Members", num: true, cell: (p) => fmtNum(p.maxUsers) },
      { label: "Projects", num: true, cell: (p) => fmtNum(p.maxProjects) },
      { label: "Assessments / month", num: true, cell: (p) => fmtNum(p.assessmentsPerMonth) },
      { label: "At once", num: true, cell: (p) => p.maxConcurrent },
      { label: "Modules", cell: (p) => h("span", { class: "small" }, p.modules.join(", ")) },
      { label: "Subscribers", num: true, cell: (p) => p.subscribers },
      { label: "Version", num: true, cell: (p) => p.version },
      editCell,
    ], monthly, "No organization plans."),
  ];
}

// ---------------------------------------------------------------- platform settings: outgoing email

const SECURITY_LABELS = { tls: "TLS (implicit, usually port 465)", starttls: "STARTTLS (usually port 587)", none: "None (unencrypted, local relay only)" };
const AUTH_LABELS = { auto: "Automatic (PLAIN or LOGIN)", login: "AUTH LOGIN", plain: "AUTH PLAIN", none: "None (the relay authorises by address)" };
const DEFAULT_PORTS = { tls: 465, starttls: 587, none: 25 };
const MAIL_KINDS = { welcome: "Welcome", signin: "Sign-in alert", operator: "Operator notice", test: "Test", password_reset: "Password reset", other: "Other" };

/**
 * The SMTP settings page: the connection, the sender, which account emails go out, a connection test, a test send,
 * and the log of every delivery attempt. The password is write-only: the API never sends it back.
 */
async function adminEmail() {
  const [s, log] = await Promise.all([api("/api/v1/admin/settings/email"), api("/api/v1/admin/settings/email/log?limit=100").catch(() => [])]);
  const canEdit = state.me.platform.permissions.includes("platform.settings.manage");
  const fields = {};
  const result = h("div", {});
  const logBox = h("div", {});
  /** Redraws the delivery log on its own, so what is typed in the form is not lost. */
  const refreshLog = async () => {
    const rows = await api("/api/v1/admin/settings/email/log?limit=100").catch(() => []);
    logBox.replaceChildren(...[logTable(rows)].flat());
  };

  const input = (name, label, opts = {}) => {
    const id = `m-${name}`;
    let el;
    if (opts.type === "select") el = h("select", { id, disabled: !canEdit }, opts.options.map(([v, l]) => h("option", { value: v, selected: v === opts.value }, l)));
    else if (opts.type === "checkbox") el = h("input", { id, type: "checkbox", checked: !!opts.value, disabled: !canEdit });
    else el = h("input", { id, type: opts.type ?? "text", value: opts.value ?? "", placeholder: opts.placeholder, autocomplete: "off", spellcheck: "false", disabled: !canEdit, min: opts.min, max: opts.max });
    fields[name] = { el, type: opts.type ?? "text" };
    if (opts.type === "checkbox") return h("div", { class: "field" }, h("label", { class: "check", for: id }, el, label), opts.hint ? h("span", { class: "hint" }, opts.hint) : null);
    return h("div", { class: "field" }, h("label", { for: id }, label), el, opts.hint ? h("span", { class: "hint" }, opts.hint) : null);
  };
  const read = () => {
    const v = {};
    for (const [k, { el, type }] of Object.entries(fields)) v[k] = type === "checkbox" ? el.checked : type === "number" ? Number(el.value) : el.value.trim();
    return v;
  };
  /** What the form holds, as the API takes it. An untouched password field means "keep the stored one". */
  const patch = () => {
    const v = read();
    const body = {
      enabled: v.enabled, host: v.host, port: v.port, security: v.security, user: v.user, authMethod: v.authMethod,
      fromName: v.fromName, fromEmail: v.fromEmail, replyTo: v.replyTo, rejectUnauthorized: v.rejectUnauthorized, timeoutMs: v.timeoutMs,
      notifyEmail: v.notifyEmail, notices: { welcome: v.welcome, signin: v.signin, operator: v.operator },
    };
    if (v.pass !== "") body.pass = v.pass;
    return body;
  };

  const server = h("div", { class: "card" },
    h("h3", {}, "SMTP server"),
    h("p", { class: "muted small" }, "Any SMTP server works. Gmail: smtp.gmail.com, port 465, TLS, your address and a 16-character app password."),
    h("div", { class: "grid g2" },
      input("host", "Host", { value: s.host, placeholder: "smtp.gmail.com" }),
      input("port", "Port", { value: s.port, type: "number", min: 1, max: 65535 }),
      input("security", "Encryption", { type: "select", value: s.security, options: Object.entries(SECURITY_LABELS) }),
      input("authMethod", "Authentication", { type: "select", value: s.authMethod, options: Object.entries(AUTH_LABELS) }),
      input("user", "Username", { value: s.user, placeholder: "you@example.com" }),
      input("pass", "Password", { type: "password", placeholder: s.passwordSet ? "unchanged — type to replace" : "not set", hint: s.passwordSet ? "Stored encrypted. Leave blank to keep it." : "An app password, API key or mailbox password." }),
    ),
    h("div", { class: "grid g2" },
      input("rejectUnauthorized", "Verify the server's TLS certificate", { type: "checkbox", value: s.rejectUnauthorized, hint: "Turn off only for a relay with a self-signed certificate on your own network." }),
      input("timeoutMs", "Timeout (ms)", { value: s.timeoutMs, type: "number", min: 1000, max: 120000 }),
    ),
  );

  const sender = h("div", { class: "card" },
    h("h3", {}, "Sender"),
    h("div", { class: "grid g3" },
      input("fromName", "From name", { value: s.fromName, placeholder: "SpiderNetra" }),
      input("fromEmail", "From address", { value: s.fromEmail, placeholder: "no-reply@example.com", hint: "Also the envelope sender. Most providers require an address they have verified." }),
      input("replyTo", "Reply-To", { value: s.replyTo, placeholder: "optional" }),
    ),
  );

  const notices = h("div", { class: "card" },
    h("h3", {}, "Which emails go out"),
    input("enabled", "Send account emails", { type: "checkbox", value: s.enabled, hint: "The master switch. Off keeps these settings but sends nothing." }),
    h("div", { class: "grid g3" },
      input("welcome", "Welcome email to each new user", { type: "checkbox", value: s.notices.welcome }),
      input("signin", "Sign-in alert to the user", { type: "checkbox", value: s.notices.signin }),
      input("operator", "Sign-up and sign-in notices to the operator", { type: "checkbox", value: s.notices.operator }),
    ),
    input("notifyEmail", "Operator address", { value: s.notifyEmail, placeholder: "ops@example.com", hint: "Where operator notices go. Empty: none are sent." }),
  );

  // Changing the encryption offers that mode's usual port, unless a port was chosen on purpose.
  fields.security.el.addEventListener("change", (e) => {
    const port = Number(fields.port.el.value);
    if (Object.values(DEFAULT_PORTS).includes(port)) fields.port.el.value = DEFAULT_PORTS[e.target.value];
  });

  const busy = async (btn, fn) => {
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Working…";
    try {
      await fn();
    } catch (x) {
      result.replaceChildren(h("div", { class: "banner bad", role: "alert" }, x.message));
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  };

  const saveBtn = () => {
    const b = h("button", { class: "btn btn-primary", onclick: () => busy(b, async () => {
      await api("/api/v1/admin/settings/email", { method: "PATCH", body: patch() });
      await route();
      flash("ok", "Email settings saved.");
    }) }, "Save settings");
    return b;
  };

  const testBtn = () => {
    const b = h("button", { class: "btn", onclick: () => busy(b, async () => {
      const r = await api("/api/v1/admin/settings/email/test", { method: "POST", body: { settings: patch() } });
      result.replaceChildren(h("div", { class: "banner ok", role: "status" },
        `Connected to ${r.host}:${r.port} in ${fmtNum(r.ms)} ms. ${r.tls ? "Encrypted" : "Not encrypted"}. ${r.authenticated ? "Credentials accepted." : "No credentials were sent."}`,
        r.capabilities.length ? h("div", { class: "small muted" }, `Server offers: ${r.capabilities.join(", ").slice(0, 300)}`) : null));
    }) }, "Test connection");
    return b;
  };

  const sendTestBtn = () => {
    const b = h("button", { class: "btn", onclick: () => busy(b, async () => {
      const sent = await ask({
        title: "Send a test email",
        intro: "Sends one real message with the settings on screen, saved or not. It is recorded in the delivery log below.",
        fields: [{ name: "to", label: "To", type: "email", value: state.me.user.email, required: true }],
        submitLabel: "Send",
        submit: (v) => api("/api/v1/admin/settings/email/test-send", { method: "POST", body: { to: v.to, settings: patch() } }),
      });
      if (sent) {
        result.replaceChildren(h("div", { class: "banner ok", role: "status" }, `Test email sent to ${sent.to} through ${sent.host} in ${fmtNum(sent.ms)} ms.`));
        await refreshLog();
      }
    }) }, "Send test email");
    return b;
  };

  const revert = h("button", { class: "btn btn-danger", onclick: async () => {
    if (await ask({
      title: "Revert to the environment",
      intro: "Deletes the saved settings, including the stored password. The server goes back to the SMTP_* environment variables, or sends no email if there are none. Audited.",
      fields: [reasonField], danger: true, submitLabel: "Revert",
      submit: (v) => api("/api/v1/admin/settings/email/revert", { method: "POST", body: v }),
    })) route();
  } }, "Revert to environment");

  logBox.replaceChildren(...[logTable(log)].flat());
  const stats = s.stats ?? { sent: 0, failed: 0, lastSentAt: null, lastFailure: null };
  const sourceNote = s.source === "database"
    ? `Saved in the portal${s.updatedBy ? ` by ${s.updatedBy}` : ""}${s.updatedAt ? ` on ${fmtDate(s.updatedAt)}` : ""}.`
    : s.source === "environment"
      ? "From the server's environment variables. Saving here stores the settings in the database, which then take precedence."
      : "Nothing is configured yet, here or in the environment.";

  return [
    header("Email (SMTP)", "Outgoing account email: the welcome message, sign-in alerts, operator notices and password-reset links.",
      canEdit ? [testBtn(), sendTestBtn(), saveBtn()] : []),
    h("div", { class: "kpis" },
      kpi("Status", s.ready ? "Sending" : s.enabled ? "Incomplete" : "Off", "Email is sent only when it is switched on and the settings are complete.", s.ready ? `${s.host}:${s.port}` : s.enabled ? "Fill in the missing fields below" : "Switch on 'Send account emails'"),
      kpi("Settings from", s.source === "database" ? "The portal" : s.source === "environment" ? "The environment" : "Nowhere", "Saved settings win over the environment.", s.environmentConfigured ? "An environment configuration exists as a fallback" : "No environment configuration"),
      kpi("Delivered", fmtNum(stats.sent), "Messages the mail server accepted (newest 2000 attempts).", stats.lastSentAt ? `Last: ${fmtDate(stats.lastSentAt)}` : "None yet"),
      kpi("Failed", fmtNum(stats.failed), "Attempts the mail server refused or that timed out.", stats.lastFailure ? `Last: ${fmtDate(stats.lastFailure.at)}` : "None"),
    ),
    h("div", { class: "banner info" }, sourceNote),
    s.passwordSet && s.keySource === "database"
      ? h("div", { class: "banner warn" }, "The SMTP password is encrypted with a key kept in the same database, which protects it from a stray log line but not from anyone holding the database file. Set SETTINGS_KEY (32 random bytes as hex) in the server's environment and save the password again to keep the key out of the database.")
      : null,
    result,
    h("div", { class: "grid" }, server, sender, notices),
    canEdit ? h("div", { class: "toolbar" }, saveBtn(), testBtn(), sendTestBtn(), h("span", { class: "grow" }), s.source === "database" ? revert : null) : h("div", { class: "banner info" }, "You can see these settings but not change them."),
    h("h3", {}, "Delivery log"),
    h("p", { class: "muted small" }, "Every attempt, newest first: the newest 2000 are kept. A failure shows exactly what the mail server said."),
    logBox,
  ];
}

/** The delivery log, drawn on its own so a test send can refresh only this part of the page. */
function logTable(rows) {
  return table([
    { label: "When", cell: (r) => fmtDate(r.at) },
    { label: "Kind", cell: (r) => MAIL_KINDS[r.kind] ?? r.kind },
    { label: "To", cell: (r) => r.to },
    { label: "Subject", cell: (r) => h("span", { class: "small" }, r.subject) },
    { label: "Server", cell: (r) => h("span", { class: "small muted" }, r.host) },
    { label: "Result", cell: (r) => [pill(r.status === "sent" ? "completed" : "failed", r.status), r.error ? h("div", { class: "small muted" }, r.error) : null] },
    { label: "Took", num: true, cell: (r) => `${fmtNum(r.ms)} ms` },
  ], rows, "No email has been sent yet.");
}

async function adminAssessments(params) {
  const status = params.get("status") ?? "";
  const offset = Number(params.get("offset")) || 0;
  const data = await api(`/api/v1/admin/assessments?${qs({ status, offset, limit: 25 })}`);
  const sel = h("select", { "aria-label": "Status", onchange: (e) => (location.hash = `#/admin/assessments?${qs({ status: e.target.value })}`) }, ["", "running", "completed", "failed", "interrupted", "cancelled", "blocked"].map((s) => h("option", { value: s, selected: s === status }, s || "All statuses")));
  return [header("Assessments", `${fmtNum(data.total)} assessments`), h("div", { class: "toolbar" }, sel), assessmentsTable(data.items, null, true), pager(data.total, offset, 25, (o) => `#/admin/assessments?${qs({ status, offset: o })}`)];
}

async function adminAudit(params) {
  const action = params.get("action") ?? "";
  const before = params.get("before") ?? "";
  const rows = await api(`/api/v1/admin/audit?${qs({ action, before, limit: 50 })}`);
  const f = h("input", { type: "search", placeholder: "Action starts with… e.g. member.", value: action, "aria-label": "Filter by action", style: "min-width:280px" });
  f.addEventListener("keydown", (e) => e.key === "Enter" && (location.hash = `#/admin/audit?${qs({ action: f.value.trim() })}`));
  return [header("Audit log", "Append-only. Records cannot be edited or deleted."), h("div", { class: "toolbar" }, f), auditTable(rows), rows.length === 50 ? h("div", { class: "pager" }, h("a", { class: "btn btn-sm", href: `#/admin/audit?${qs({ action, before: rows[rows.length - 1].seq })}` }, "Older")) : null];
}

// ---------------------------------------------------------------- shared tables

function auditTable(rows) {
  return table([
    { label: "When", cell: (r) => fmtDate(r.at) },
    { label: "Actor", cell: (r) => [r.actor, r.actorRole ? h("div", { class: "small muted" }, r.actorRole.replace(/_/g, " ")) : null] },
    { label: "Action", cell: (r) => h("span", { class: "mono" }, r.action) },
    { label: "Resource", cell: (r) => [r.resourceType, r.resourceId ? h("div", { class: "mono muted" }, r.resourceId) : null] },
    { label: "Outcome", cell: (r) => pill(r.outcome) },
    { label: "Reason", cell: (r) => r.reason ?? "" },
    { label: "Details", cell: (r) => (Object.keys(r.details ?? {}).length ? h("details", {}, h("summary", { class: "small" }, "view"), h("pre", { class: "mono", style: "white-space:pre-wrap;max-width:420px" }, JSON.stringify(r.details, null, 2))) : "") },
  ], rows, "No audit events.");
}

function assessmentsTable(items, ctx, withOrg = false) {
  const canCancel = ctx?.org.permissions.includes("assessments.execute");
  return table([
    withOrg ? { label: "Organization", cell: (a) => h("a", { href: `#/admin/organizations/${a.orgId}` }, a.orgName) } : null,
    { label: "Started", cell: (a) => [fmtDate(a.createdAt), h("div", { class: "mono muted" }, a.id)] },
    { label: "Project", cell: (a) => [a.projectName ?? a.projectId, h("div", { class: "small muted" }, a.targetOrigin)] },
    { label: "Status", cell: (a) => [pill(a.status), a.blockReason ? h("div", { class: "small muted" }, a.blockReason.replace(/_/g, " ")) : null, a.error ? h("div", { class: "small muted" }, a.error) : null] },
    { label: "Modules", cell: (a) => h("span", { class: "small" }, a.modules.join(", ")) },
    { label: "Safety", cell: (a) => a.safety },
    { label: "Pages", num: true, cell: (a) => fmtNum(a.pages) },
    { label: "Findings (C/M/m/i)", cell: (a) => sevCounts(a.findings) },
    { label: "Duration", num: true, cell: fmtDuration },
    { label: "Extension", cell: (a) => [a.installationLabel ?? "–", a.extensionVersion ? h("div", { class: "mono muted" }, a.extensionVersion) : null] },
    canCancel ? { label: "", cell: (a) => (a.status === "running" ? h("button", { class: "btn btn-sm btn-danger", onclick: async () => {
      if (await ask({ title: "Cancel assessment", intro: "Use this when the extension can no longer report (for example the browser was closed). It is metered by the usual policy.", fields: [reasonField], danger: true, submitLabel: "Cancel assessment", submit: (v) => api(`/api/v1/orgs/${ctx.org.id}/assessments/${a.id}/cancel`, { method: "POST", body: v }) })) route();
    } }, "Cancel") : null) } : null,
  ].filter(Boolean), items, "No assessments yet.");
}

function membersTable(members, ctx) {
  const can = ctx?.org.permissions.includes("members.manage") && ctx.org.status === "active";
  const RANK = { owner: 5, admin: 4, lead: 3, tester: 2, viewer: 1 };
  const mine = ctx ? RANK[ctx.org.role] : 0;
  return table([
    { label: "Member", cell: (m) => [h("b", {}, m.name), h("div", { class: "small muted" }, m.email)] },
    { label: "Role", cell: (m) => {
      if (!can || m.id === state.me.user.id || RANK[m.role] >= mine) return pill("info", m.role);
      return h("select", { "aria-label": `Role of ${m.email}`, onchange: async (e) => {
        try {
          await api(`/api/v1/orgs/${ctx.org.id}/members/${m.id}`, { method: "PATCH", body: { role: e.target.value } });
          flash("ok", `${m.email} is now ${e.target.value}.`);
        } catch (x) {
          flash("bad", x.message);
        }
        route();
      } }, ["admin", "lead", "tester", "viewer"].filter((r) => RANK[r] < mine).map((r) => h("option", { value: r, selected: r === m.role }, r)));
    } },
    { label: "Status", cell: (m) => pill(m.status) },
    { label: "Last sign-in", cell: (m) => fmtDate(m.last_login_at) },
    { label: "Joined", cell: (m) => fmtDay(m.created_at) },
    can ? { label: "", cell: (m) => {
      const out = [];
      if (m.id !== state.me.user.id && m.role !== "owner" && RANK[m.role] < mine) out.push(h("button", { class: "btn btn-sm btn-danger", onclick: async () => {
        if (await ask({ title: `Remove ${m.email}`, intro: "Their access ends immediately. Their audit history is kept.", fields: [], danger: true, submitLabel: "Remove", submit: () => api(`/api/v1/orgs/${ctx.org.id}/members/${m.id}/remove`, { method: "POST" }) })) route();
      } }, "Remove"));
      if (ctx.org.role === "owner" && m.id !== state.me.user.id) out.push(h("button", { class: "btn btn-sm", onclick: async () => {
        if (await ask({ title: "Transfer ownership", intro: `${m.email} becomes the owner; you become an admin.`, fields: [], submitLabel: "Transfer", submit: () => api(`/api/v1/orgs/${ctx.org.id}/members/${m.id}/transfer-ownership`, { method: "POST" }) })) await refreshMe(), route();
      } }, "Make owner"));
      return out;
    } } : null,
  ].filter(Boolean), members);
}

function invitationsTable(invs, ctx) {
  const can = ctx?.org.permissions.includes("members.invite") && ctx.org.status === "active";
  return table([
    { label: "Email", cell: (i) => i.email },
    { label: "Role", cell: (i) => i.role },
    { label: "State", cell: (i) => pill(i.state) },
    { label: "Sent", cell: (i) => fmtDate(i.created_at) },
    { label: "Expires", cell: (i) => fmtDate(i.expires_at) },
    can ? { label: "", cell: (i) => (i.state === "pending" ? h("button", { class: "btn btn-sm btn-danger", onclick: async () => {
      try {
        await api(`/api/v1/orgs/${ctx.org.id}/invitations/${i.id}/revoke`, { method: "POST" });
      } catch (x) {
        flash("bad", x.message);
      }
      route();
    } }, "Revoke") : null) } : null,
  ].filter(Boolean), invs, "No invitations.");
}

function installationsTable(rows, ctx) {
  const can = ctx?.org.permissions.includes("installations.manage") && ctx.org.status === "active";
  return table([
    { label: "Label", cell: (r) => [h("b", {}, r.label), h("div", { class: "mono muted" }, `${r.token_prefix}…`)] },
    { label: "Status", cell: (r) => pill(r.revoked_at ? "revoked" : "active") },
    { label: "Extension version", cell: (r) => r.extension_version ?? "–" },
    { label: "Last seen", cell: (r) => fmtDate(r.last_seen_at) },
    { label: "Registered", cell: (r) => fmtDay(r.created_at) },
    can ? { label: "", cell: (r) => (r.revoked_at ? null : h("button", { class: "btn btn-sm btn-danger", onclick: async () => {
      if (await ask({ title: `Revoke ${r.label}`, intro: "The extension using this token can no longer start or report assessments.", fields: [reasonField], danger: true, submitLabel: "Revoke", submit: (v) => api(`/api/v1/orgs/${ctx.org.id}/installations/${r.id}/revoke`, { method: "POST", body: v }) })) route();
    } }, "Revoke")) } : null,
  ].filter(Boolean), rows, "No extension installations registered.");
}

function projectsBody(projects, ctx) {
  const can = ctx?.org.status === "active";
  const canProj = can && ctx.org.permissions.includes("projects.manage");
  const canScope = can && ctx.org.permissions.includes("scopes.manage");
  if (!projects.length) return h("div", { class: "card empty" }, "No projects yet.");
  return paged(projects, (slice) => slice.map((p) => h("div", { class: "card", style: "margin-bottom:12px" },
    h("div", { class: "head", style: "margin-bottom:8px" },
      h("div", {}, h("h2", { style: "margin:0" }, p.name, " ", pill(p.environment === "production" ? "suspended" : "info", p.environment)), p.description ? h("p", { class: "muted small" }, p.description) : null),
      h("div", { class: "actions" },
        canScope ? h("button", { class: "btn btn-sm", onclick: async () => {
          if (await ask({ title: `Authorize an origin for ${p.name}`, intro: "Only exact origins (scheme, host and port). SpiderNetra may test nothing else for this project.", fields: [
            { name: "origin", label: "Origin", placeholder: "https://staging.example.com", required: true },
            { name: "includeSubdomains", label: "Also allow its subdomains", type: "checkbox", hint: "Only if every subdomain is yours and authorized for testing." },
            { name: "reason", label: "Why this origin may be tested", type: "textarea", required: true, hint: "For example: our QA environment, change ticket 1234." },
          ], submitLabel: "Authorize", submit: (v) => api(`/api/v1/orgs/${ctx.org.id}/projects/${p.id}/scopes`, { method: "POST", body: v }) })) route();
        } }, "Authorize origin") : null,
        canProj ? h("button", { class: "btn btn-sm btn-danger", onclick: async () => {
          if (await ask({ title: `Archive ${p.name}`, intro: "No new assessments can use it. Past assessments stay.", fields: [reasonField], danger: true, submitLabel: "Archive", submit: (v) => api(`/api/v1/orgs/${ctx.org.id}/projects/${p.id}/archive`, { method: "POST", body: v }) })) route();
        } }, "Archive") : null,
      ),
    ),
    p.environment === "production" ? h("div", { class: "banner warn small" }, "Production project: the extension may use at most the Standard safety level.") : null,
    table([
      { label: "Authorized origin", cell: (s) => h("span", { class: "mono" }, s.origin) },
      { label: "Subdomains", cell: (s) => (s.includeSubdomains ? "allowed" : "no") },
      { label: "Reason", cell: (s) => s.reason },
      { label: "Added", cell: (s) => fmtDay(s.createdAt) },
      canScope ? { label: "", cell: (s) => h("button", { class: "btn btn-sm btn-danger", onclick: async () => {
        if (await ask({ title: `Remove ${s.origin}`, intro: "Running assessments are told to stop at their next page.", fields: [reasonField], danger: true, submitLabel: "Remove", submit: (v) => api(`/api/v1/orgs/${ctx.org.id}/projects/${p.id}/scopes/${s.id}/remove`, { method: "POST", body: v }) })) route();
      } }, "Remove") } : null,
    ].filter(Boolean), p.scopes, "No origins authorized: assessments cannot start for this project yet."),
  )), { sizes: [10, 25, 50], label: "Project pages" });
}

function usageBody(u) {
  const a = u.entitlements.assessments;
  return [
    u.warning === "exhausted" ? h("div", { class: "banner bad" }, `The assessment quota for ${u.period} is used up. New assessments are blocked until ${fmtDay(a.resetsAt)}.`) : u.warning ? h("div", { class: "banner warn" }, `${u.percentUsed}% of this month's assessments are used.`) : null,
    h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", {}, `Assessments in ${u.period}`), quotaMeter(a), h("p", { class: "small muted", style: "margin-top:8px" }, "Metering: one assessment counts when it inspects at least one page, whatever its outcome. One that fails or stops before any page does not count.")),
      h("div", { class: "card" }, h("h2", {}, "Per day"), stackedBars(u.daily, [{ key: "assessments", label: "Assessments", cls: "c-brand" }], "Assessments per day", { from: `${u.period}-01`, to: new Date().toISOString().slice(0, 7) === u.period ? new Date().toISOString().slice(0, 10) : new Date(Date.UTC(Number(u.period.slice(0, 4)), Number(u.period.slice(5, 7)), 0)).toISOString().slice(0, 10) })),
      h("div", { class: "card" }, h("h2", {}, "By project"), hbars(u.byProject.map((r) => [r.project, r.assessments]))),
      h("div", { class: "card" }, h("h2", {}, "Previous periods"), table([{ label: "Period", cell: (r) => r.period }, { label: "Assessments", num: true, cell: (r) => fmtNum(r.assessments) }], u.periods, "No history yet.")),
    ),
    h("h3", {}, "Usage by event type"),
    table([{ label: "Event", cell: (r) => h("span", { class: "mono" }, r.type) }, { label: "Quantity", num: true, cell: (r) => `${fmtNum(r.quantity)} ${r.unit}` }, { label: "Billable", num: true, cell: (r) => fmtNum(r.billable) }], u.byType, "No usage this period."),
    h("h3", {}, "Ledger (latest 50 events)"),
    table([{ label: "When", cell: (r) => fmtDate(r.at) }, { label: "Event", cell: (r) => h("span", { class: "mono" }, r.type) }, { label: "Quantity", num: true, cell: (r) => `${fmtNum(r.quantity)} ${r.unit}` }, { label: "Billable", cell: (r) => (r.billable ? "yes" : "no") }, { label: "Assessment", cell: (r) => h("span", { class: "mono muted" }, r.assessment_id ?? "–") }], u.recent, "No usage events."),
  ];
}

// ---------------------------------------------------------------- customer workspace pages

async function orgPage(ctx, section, params) {
  const id = ctx.org.id;
  const suspended = ctx.org.status !== "active" ? h("div", { class: "banner bad" }, "This organization is suspended: you can read its data, but changes and new assessments are not allowed. Contact SpiderNetra support.") : null;
  const can = (p) => ctx.org.permissions.includes(p) && ctx.org.status === "active";
  if (section === "overview") {
    const d = await api(`/api/v1/orgs/${id}/overview`);
    return [suspended, header(d.organization.name, "Workspace overview"), orgOverviewBody(d)];
  }
  if (section === "projects") {
    const projects = await api(`/api/v1/orgs/${id}/projects`);
    const create = can("projects.manage") ? h("button", { class: "btn btn-primary", onclick: async () => {
      if (await ask({ title: "New project", fields: [
        { name: "name", label: "Name", required: true },
        { name: "description", label: "Description" },
        { name: "environment", label: "Environment", type: "select", value: "staging", options: ["development", "qa", "staging", "production"].map((e) => ({ value: e, label: e })) },
      ], submitLabel: "Create", submit: (v) => api(`/api/v1/orgs/${id}/projects`, { method: "POST", body: v }) })) route();
    } }, "New project") : null;
    return [suspended, header("Projects", "Each project lists the origins SpiderNetra is authorized to test.", [create]), projectsBody(projects, ctx)];
  }
  if (section === "assessments") {
    const status = params.get("status") ?? "";
    const offset = Number(params.get("offset")) || 0;
    const data = await api(`/api/v1/orgs/${id}/assessments?${qs({ status, offset, limit: 25 })}`);
    const sel = h("select", { "aria-label": "Status", onchange: (e) => (location.hash = `#/org/${id}/assessments?${qs({ status: e.target.value })}`) }, ["", "running", "completed", "failed", "interrupted", "cancelled", "blocked"].map((s) => h("option", { value: s, selected: s === status }, s || "All statuses")));
    return [suspended, header("Assessments", "Started from the SpiderNetra extension; results are reported here."), h("div", { class: "toolbar" }, sel), assessmentsTable(data.items, ctx), pager(data.total, offset, 25, (o) => `#/org/${id}/assessments?${qs({ status, offset: o })}`)];
  }
  if (section === "team") {
    const [members, invitations] = await Promise.all([api(`/api/v1/orgs/${id}/members`), ctx.org.permissions.includes("members.invite") ? api(`/api/v1/orgs/${id}/invitations`) : Promise.resolve(null)]);
    const RANK = { owner: 5, admin: 4, lead: 3, tester: 2, viewer: 1 };
    const invite = can("members.invite") ? h("button", { class: "btn btn-primary", onclick: async () => {
      const out = await ask({ title: "Invite a member", fields: [
        { name: "email", label: "Email", type: "email", required: true },
        { name: "role", label: "Role", type: "select", value: "tester", options: ["admin", "lead", "tester", "viewer"].filter((r) => RANK[r] < RANK[ctx.org.role]).map((r) => ({ value: r, label: r })) },
      ], submitLabel: "Create invitation", submit: (v) => api(`/api/v1/orgs/${id}/invitations`, { method: "POST", body: v }) });
      if (out?.acceptPath) {
        await showSecret("Invitation link", out.note, location.origin + out.acceptPath);
        route();
      }
    } }, "Invite member") : null;
    const leave = ctx.org.role !== "owner" ? h("button", { class: "btn btn-danger", onclick: async () => {
      if (await ask({ title: `Leave ${ctx.org.name}`, intro: "You will lose access to this organization.", fields: [], danger: true, submitLabel: "Leave", submit: () => api(`/api/v1/orgs/${id}/members/${state.me.user.id}/remove`, { method: "POST" }) })) {
        await refreshMe();
        location.hash = defaultRoute();
      }
    } }, "Leave organization") : null;
    return [suspended, header("Team", `${members.length} member${members.length === 1 ? "" : "s"}`, [invite, leave]), membersTable(members, ctx), invitations ? [h("h3", {}, "Invitations"), invitationsTable(invitations, ctx)] : null];
  }
  if (section === "installations") {
    const rows = await api(`/api/v1/orgs/${id}/installations`);
    const add = can("installations.manage") ? h("button", { class: "btn btn-primary", onclick: async () => {
      const out = await ask({ title: "Register an extension installation", intro: "Creates a token for one SpiderNetra extension. Paste it into the extension's Settings.", fields: [{ name: "label", label: "Label", placeholder: "e.g. QA laptop – Priya", required: true }], submitLabel: "Create token", submit: (v) => api(`/api/v1/orgs/${id}/installations`, { method: "POST", body: v }) });
      if (out?.token) {
        await showSecret("Installation token", out.note, out.token);
        route();
      }
    } }, "Register installation") : null;
    return [suspended, header("Extension installations", "Each SpiderNetra extension authenticates with its own revocable token.", [add]), installationsTable(rows, ctx)];
  }
  if (section === "usage") return [suspended, header("Usage", "Current period and history, from the usage ledger."), usageBody(await api(`/api/v1/orgs/${id}/usage`))];
  if (section === "subscription") {
    const [{ subscription: sub, entitlements: e }, acc, plans, pays] = await Promise.all([
      api(`/api/v1/orgs/${id}/subscription`),
      api(`/api/v1/account?orgId=${id}`),
      api("/api/v1/plans"),
      api(`/api/v1/orgs/${id}/payments`),
    ]);
    const term = e.quotaMode === "term";
    const buy = async (p) => {
      try {
        const r = await api("/api/v1/account/checkout", { method: "POST", body: { planId: p.id, orgId: id } });
        window.open(r.checkoutPath, "_blank", "noopener");
        flash("info", "Checkout opened in a new tab. Come back here and refresh after paying.");
      } catch (x) {
        flash("bad", x.message);
      }
    };
    const paid = plans.filter((p) => !p.isFree);
    return [suspended, header("Subscription", term ? "Your scan plan, what is left, and plans you can buy." : "Plan changes and renewals for organization plans are handled by SpiderNetra (manual billing)."),
      h("div", { class: "grid g2" },
        h("div", { class: "card" }, h("h2", {}, sub?.planName ?? "No plan"), sub ? h("dl", { class: "kv" },
          h("dt", {}, "Status"), h("dd", {}, pill(sub.effectiveStatus)),
          h("dt", {}, term ? "Valid" : "Current period"), h("dd", {}, `${fmtDay(sub.periodStart)} – ${fmtDay(sub.periodEnd)}`),
          term ? null : [h("dt", {}, "Grace period"), h("dd", {}, `${sub.graceDays} days after the period ends`)],
        ) : null,
          h("h3", {}, term ? "Scans" : "Assessments this month"), quotaMeter(e.assessments),
          sub?.effectiveStatus === "grace" ? h("div", { class: "banner warn", style: "margin-top:10px" }, "Your subscription period has ended. Assessments still work during the grace period; renew to avoid interruption.") : null,
          sub?.effectiveStatus === "expired" ? h("div", { class: "banner bad", style: "margin-top:10px" }, "Your plan has expired. New scans are blocked; your reports remain available. Buy a plan to continue.") : null,
          !sub || e.assessments.remaining > 0 || sub.effectiveStatus === "expired" ? null : h("div", { class: "banner bad", style: "margin-top:10px" }, "You have used all your scans. Buy a plan to continue."),
        ),
        h("div", { class: "card" }, h("h2", {}, "What your plan includes"), h("dl", { class: "kv" },
          h("dt", {}, "Members"), h("dd", {}, fmtNum(e.plan.maxUsers)),
          h("dt", {}, "Projects"), h("dd", {}, fmtNum(e.plan.maxProjects)),
          term ? [h("dt", {}, "Scans"), h("dd", {}, `${fmtNum(e.plan.scanQuota)} for ${fmtNum(e.plan.validityDays)} days`)] : [h("dt", {}, "Assessments / month"), h("dd", {}, fmtNum(e.plan.assessmentsPerMonth))],
          h("dt", {}, "At once"), h("dd", {}, e.plan.maxConcurrent),
          h("dt", {}, "Modules"), h("dd", {}, e.plan.modules.join(", ")),
        )),
      ),
      term && paid.length ? [
        h("h3", {}, "Plans"),
        acc.canPurchase ? null : h("div", { class: "banner info" }, ctx.org.permissions.includes("organizations.update") ? "Online payment is not configured on this server yet. Contact SpiderNetra to change your plan." : "Only the workspace owner or an admin can buy a plan."),
        h("div", { class: "grid g3" }, paid.map((p) => h("div", { class: "card" },
          h("h2", {}, p.name),
          h("div", { class: "kpi", style: "border:0;padding:0" }, h("div", { class: "v" }, money(p.price, p.currency)), h("div", { class: "d" }, `for ${p.validityDays} days`)),
          h("p", { style: "margin:8px 0" }, `${fmtNum(p.scanQuota)} URL scans`),
          h("p", { class: "small muted" }, p.description),
          h("button", { class: "btn btn-primary", disabled: !acc.canPurchase, onclick: () => buy(p) }, sub?.planId === p.id ? "Renew" : "Buy"),
        ))),
        h("p", { class: "small muted", style: "margin-top:8px" }, "Buying while a plan is active adds the new scans to your unused ones and extends from your current end date. Prices include applicable taxes as configured by SpiderNetra."),
      ] : null,
      h("h3", {}, "Payments"),
      paymentsTable(pays.items, false),
    ];
  }
  if (section === "audit") return [suspended, header("Audit log", "Changes made in this organization."), auditTable(await api(`/api/v1/orgs/${id}/audit?limit=100`))];
  return h("div", { class: "card empty" }, "Page not found.");
}

// ---------------------------------------------------------------- router

function defaultRoute() {
  const me = state.me;
  if (!me) return "#/login";
  if (me.platform) return "#/admin/overview";
  if (me.organizations.length) return `#/org/${me.organizations[0].id}/overview`;
  return "#/none";
}

async function refreshMe() {
  state.me = await api("/api/v1/auth/me").catch(() => null);
}

async function route() {
  const [pathPart, query = ""] = location.hash.replace(/^#/, "").split("?");
  const parts = pathPart.split("/").filter(Boolean);
  const params = new URLSearchParams(query);
  if (parts[0] === "accept" && parts[1]) return app.replaceChildren(await acceptPage(parts[1]));
  if (parts[0] === "reset" && parts[1]) return app.replaceChildren(resetPage(parts[1]));
  if (parts[0] === "signup") return app.replaceChildren(signupPage());
  if (!state.me) await refreshMe();
  if (!state.me || parts[0] === "login") {
    if (state.me && parts[0] === "login") return (location.hash = defaultRoute());
    return app.replaceChildren(loginPage());
  }
  if (parts[0] === "none" || (!parts.length && !state.me.platform && !state.me.organizations.length)) {
    return app.replaceChildren(h("div", { class: "auth" }, h("div", { class: "card" }, h("h2", {}, "No workspace yet"), h("p", { class: "muted" }, "Your account is not a member of any organization. Ask your organization's admin for an invitation."), h("button", { class: "btn", onclick: logout }, "Sign out"))));
  }
  try {
    if (parts[0] === "admin" && state.me.platform) {
      const section = parts[1] ?? "overview";
      const ctx = { kind: "admin" };
      app.replaceChildren(shell(ctx, section, h("p", { class: "muted" }, "Loading…")));
      let content;
      if (section === "overview") content = await adminOverview(params);
      else if (section === "organizations" && parts[2]) content = await adminOrganization(parts[2], params);
      else if (section === "organizations") content = await adminOrganizations(params);
      else if (section === "users" && parts[2]) content = await adminUser(parts[2], params);
      else if (section === "users") content = await adminUsers(params);
      else if (section === "payments") content = await adminPayments(params);
      else if (section === "plans") content = await adminPlans();
      else if (section === "assessments") content = await adminAssessments(params);
      else if (section === "email") content = await adminEmail();
      else if (section === "audit") content = await adminAudit(params);
      else content = h("div", { class: "card empty" }, "Page not found.");
      return app.replaceChildren(shell(ctx, section, content));
    }
    if (parts[0] === "org" && parts[1]) {
      const org = state.me.organizations.find((o) => o.id === parts[1]);
      if (!org) return (location.hash = defaultRoute());
      const section = parts[2] ?? "overview";
      const ctx = { kind: "org", org };
      app.replaceChildren(shell(ctx, section, h("p", { class: "muted" }, "Loading…")));
      return app.replaceChildren(shell(ctx, section, await orgPage(ctx, section, params)));
    }
    location.hash = defaultRoute();
  } catch (x) {
    const main = document.getElementById("main");
    const msg = h("div", { class: "banner bad", role: "alert" }, x.status === 403 ? "You do not have permission to view this page." : x.message);
    if (main) main.replaceChildren(msg);
    else app.replaceChildren(msg);
  }
}

window.addEventListener("hashchange", route);
route();
