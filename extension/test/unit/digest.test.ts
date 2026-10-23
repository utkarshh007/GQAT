import assert from "node:assert/strict";
import { test } from "node:test";
import { buildDigest, describeControl, sanitizeDigest, type RawControl, type RawPage } from "../../src/engine/digest.ts";

const ctl = (id: string, text: string, extra: Partial<RawControl> = {}): RawControl => ({
  id,
  tag: "button",
  role: "button",
  text,
  ariaLabel: "",
  title: "",
  name: "",
  elId: "",
  value: "",
  href: "",
  inputType: "button",
  context: "",
  formMethod: "",
  formId: "",
  submits: false,
  disabled: false,
  box: { x: 0, y: 0, w: 10, h: 10 },
  ...extra,
});
const raw = (controls: RawControl[], text = "Hello"): RawPage => ({
  url: "https://a.test/",
  title: "A",
  text,
  controls,
  forms: [{ id: "f1", method: "post", action: "https://a.test/x", submitId: "", heading: "Profile", fields: [{ id: "i1", label: "Email", type: "email", required: true, name: "email", placeholder: "", min: "", max: "", maxLength: -1, pattern: "", autocomplete: "", options: [] }] }],
  errors: ["Name is required"],
  links: [],
  mutations: 0,
});

test("digest marks risky controls for the level and keeps the contract shape", () => {
  const { digest, riskyReasons } = buildDigest(raw([ctl("n1", "Delete account"), ctl("n2", "Show details"), ctl("n3", "Gone", { disabled: true })]), "safe");
  assert.deepEqual(
    digest.controls.map((c) => [c.id, c.risky]),
    [
      ["n1", true],
      ["n2", false],
    ],
  );
  assert.deepEqual(riskyReasons.get("n1"), ["delete"]);
  assert.deepEqual(Object.keys(digest).sort(), ["controls", "errors", "forms", "text", "title", "url"]);
  assert.deepEqual(digest.forms[0], { id: "f1", fields: [{ id: "i1", label: "Email", type: "email", required: true }] });
  assert.deepEqual(Object.keys(digest.controls[0]!).sort(), ["box", "id", "inputType", "risky", "role", "tag", "text"]);
});

test("digest caps controls at 120 and text at 4000 characters", () => {
  const many = Array.from({ length: 200 }, (_, i) => ctl("n" + i, "Button " + i));
  const { digest } = buildDigest(raw(many, "x".repeat(9000)), "safe");
  assert.equal(digest.controls.length, 120);
  assert.equal(digest.text.length, 4000);
});

test("sanitizeDigest removes configured passwords and card numbers", () => {
  const { digest } = buildDigest(raw([ctl("n1", "Pay with 4242 4242 4242 4242")], "Your password is Sup3r-Secret! and card 4111-1111-1111-1111"), "full");
  const s = sanitizeDigest(digest, ["Sup3r-Secret!"]);
  assert.ok(!s.text.includes("Sup3r-Secret!"));
  assert.ok(!s.text.includes("4111-1111-1111-1111"));
  assert.ok(!s.controls[0]!.text.includes("4242 4242"));
  assert.ok(s.text.includes("[redacted]"));
});

test("describeControl gives human names for steps", () => {
  assert.equal(describeControl(ctl("n1", "Export CSV")), 'button "Export CSV"');
  assert.equal(describeControl(ctl("n1", "Pricing", { tag: "a", role: "link", href: "https://a.test/p" })), 'link "Pricing"');
  assert.equal(describeControl(ctl("n1", "", { tag: "input", inputType: "email", role: "textbox" })), "unnamed email field");
});
