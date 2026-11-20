// Regression tests for false positives and stuck scans seen in real runs (Netras on a private host, Tabletop on
// localhost): each case is a finding the spider reported that was not a defect, or a loop it got stuck in.
import assert from "node:assert/strict";
import { test } from "node:test";
import { controlKey, localDecide, summarizeAction } from "../../src/engine/brain.ts";
import type { RawControl } from "../../src/engine/digest.ts";
import { isPrivateHost } from "../../src/engine/headers.ts";
import { loginFields } from "../../src/engine/login.ts";
import { servesData } from "../../src/engine/modes/api.ts";
import { classifyOutcome, firstLine, leaksStackTrace } from "../../src/engine/outcome.ts";
import { readableBody, verboseLeak } from "../../src/engine/security/errorhelpers.ts";
import type { DecideRequest, PageDigest } from "../../src/shared/types.ts";

const box = { x: 0, y: 0, w: 1, h: 1 };

test("a sidebar toggle is one control: the spider does not flip it open and shut", () => {
  assert.equal(controlKey("Collapse sidebar"), controlKey("Expand sidebar"));
  assert.equal(controlKey("Show the AI assistant"), controlKey("Hide the AI assistant"));
  assert.notEqual(controlKey("Profile"), controlKey("Settings"));
  // After "Collapse sidebar" was pressed, the "Expand sidebar" button (a new element id) is not new.
  const page: PageDigest = {
    url: "https://a.test/dashboard",
    title: "Dashboard",
    text: "",
    controls: [
      { id: "n7", role: "button", text: "Expand sidebar", tag: "button", risky: false, box },
      { id: "n8", role: "link", text: "Reports", tag: "a", href: "https://a.test/reports", risky: false, box },
    ],
    forms: [],
    errors: [],
  };
  const history = [{ action: summarizeAction({ kind: "click", target: "n4" }, "Collapse sidebar"), url: "https://a.test/dashboard" }];
  const req: DecideRequest = { runId: "r", mode: "explore", goal: "g", page, history, budget: { secondsLeft: 60 }, safety: "safe", scope: ["https://a.test"] };
  assert.deepEqual(localDecide(req).action, { kind: "navigate", url: "https://a.test/reports" });
});

test("a Next.js bundle URL is not a server file path; a real path still is", () => {
  const html = `<!DOCTYPE html><html><head><script src="/_next/static/chunks/app/layout-c00dfb45880f0c4f.js" async></script></head><body><p>Controls</p><script>self.__next_f.push([1,"/app/layout-c00dfb45880f0c4f.js"])</script></body></html>`;
  assert.equal(verboseLeak(html), null);
  assert.equal(verboseLeak(`{"error":"ENOENT: no such file '/app/src/routes/users.js'"}`)?.what, "a server file path");
  assert.equal(verboseLeak(`<html><body><pre>Error at /var/www/html/index.php line 3</pre></body></html>`)?.what, "a server file path");
  // Bundle names inside a page's scripts are not a stack-trace leak either.
  assert.equal(leaksStackTrace(`<html><body><h1>404</h1><script src="/_next/static/chunks/node_modules_next_dist_client_1a2b.js"></script></body></html>`), null);
  assert.match(readableBody("<html><body><h1>Not found</h1></body></html>"), /Not found/);
});

test("a page-component request or an error object is not data served without credentials", () => {
  assert.equal(servesData("https://a.test/settings?_rsc=iRjT", `1:"$Sreact.fragment"`, "text/x-component"), false);
  assert.equal(servesData("https://a.test/settings", "<!DOCTYPE html><html></html>", "text/html"), false);
  assert.equal(servesData("https://a.test/api/me", `{"error":"unauthorized","statusCode":401}`, "application/json"), false);
  assert.equal(servesData("https://a.test/api/users", `[]`, "application/json"), false);
  assert.equal(servesData("https://a.test/api/users", `[{"id":1,"email":"a@b.c"}]`, "application/json"), true);
  assert.equal(servesData("https://a.test/api/me", `{"id":1,"name":"Ada"}`, "application/json; charset=utf-8"), true);
});

test("private network hosts are internal applications", () => {
  for (const h of ["10.5.80.172", "192.168.1.4", "172.20.0.3", "localhost", "intranet", "app.corp", "build.internal"]) assert.equal(isPrivateHost(h), true, h);
  for (const h of ["example.com", "8.8.8.8", "172.32.0.1", "staging.example.org"]) assert.equal(isPrivateHost(h), false, h);
});

test("the reason for a refusal quotes the error, not a banner that came first", () => {
  const added = "Your licence expires in 2 day(s), on 20/11/2026. Contact support to renew it. Failed to update profile";
  const v = classifyOutcome({ beforeText: "", afterText: added, visibleErrors: [], nativeInvalid: false, statuses: [400], exceptions: 0, urlChanged: false });
  assert.equal(v.outcome, "refused");
  assert.match(v.why, /Failed to update profile/);
  assert.doesNotMatch(v.why, /licence/);
  assert.match(firstLine("Banner text\nSaved successfully", /success/i), /^Saved successfully$/);
});

const ctl = (o: Partial<RawControl> & { id: string }): RawControl => ({ tag: "input", role: "textbox", text: "", ariaLabel: "", title: "", name: "", elId: "", value: "", href: "", inputType: "text", context: "", formMethod: "", formId: "", submits: false, disabled: false, box, ...o });

test("login fields are found on a page without a <form> (React login screens)", () => {
  const controls = [
    ctl({ id: "n1", tag: "a", role: "link", text: "Help", href: "https://a.test/help", inputType: "" }),
    ctl({ id: "n2", text: "Search", inputType: "search" }),
    ctl({ id: "n3", text: "Work email", inputType: "email" }),
    ctl({ id: "n4", text: "Password", inputType: "password" }),
    ctl({ id: "n5", tag: "button", role: "button", text: "Sign in with Google", inputType: "button" }),
    ctl({ id: "n6", tag: "button", role: "button", text: "Sign in", inputType: "button" }),
  ];
  const f = loginFields(controls);
  assert.equal(f.user?.id, "n3");
  assert.equal(f.pw?.id, "n4");
  assert.equal(f.submit?.id, "n6");
});

test("login fields: the form's own submit button, and a two-step screen without a password yet", () => {
  const inForm = loginFields([
    ctl({ id: "n1", name: "username", formId: "f1" }),
    ctl({ id: "n2", inputType: "password", formId: "f1" }),
    ctl({ id: "n3", tag: "button", role: "button", text: "Go", inputType: "submit", formId: "f1", submits: true }),
  ]);
  assert.equal(inForm.user?.id, "n1");
  assert.equal(inForm.submit?.id, "n3");
  const step1 = loginFields([ctl({ id: "n1", text: "Email address", inputType: "email" }), ctl({ id: "n2", tag: "button", role: "button", text: "Continue", inputType: "button" })]);
  assert.equal(step1.pw, undefined);
  assert.equal(step1.user?.id, "n1");
  assert.equal(step1.submit?.id, "n2");
  // A disabled password field is not a way in.
  assert.equal(loginFields([ctl({ id: "n1", inputType: "password", disabled: true })]).pw, undefined);
});
