// SpiderNetra checkout page. The link's fragment carries "<paymentId>.<one-time checkout token>" (fragments are never
// sent to servers or logged). The page never decides that a payment succeeded: it forwards the provider's signed
// result to the server, which verifies it before activating the plan.

const box = document.getElementById("checkout");
const [paymentId, token] = location.hash.slice(1).split(".");

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs ?? {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, String(v));
  }
  for (const c of kids.flat()) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

async function post(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error?.message ?? `request failed (${r.status})`);
  return data;
}

const money = (minor, currency) => new Intl.NumberFormat(currency === "INR" ? "en-IN" : undefined, { style: "currency", currency }).format(minor / 100);
const brand = () => h("div", { class: "brand" }, h("img", { src: "/portal/logo.svg", alt: "" }), h("div", {}, h("b", {}, "SpiderNetra"), h("span", {}, "Secure checkout")));

function show(...content) {
  box.replaceChildren(brand(), ...content);
}

function summary(s) {
  return h("dl", { class: "kv", style: "margin:10px 0 16px" },
    h("dt", {}, "Plan"), h("dd", {}, s.plan.name),
    h("dt", {}, "Includes"), h("dd", {}, `${s.plan.scanQuota.toLocaleString()} URL scans for ${s.plan.validityDays} days`),
    h("dt", {}, "Account"), h("dd", {}, s.email),
    h("dt", {}, "Amount"), h("dd", {}, h("b", {}, money(s.amount, s.currency))),
  );
}

function done(p) {
  show(
    h("div", { class: "banner ok", role: "status" }, `Payment received. Your ${p.plan} plan is active.`),
    h("p", {}, "Go back to the SpiderNetra extension and press Refresh: your new scans are ready."),
    h("p", { class: "small muted" }, `Payment reference: ${p.providerPaymentId ?? p.id}`),
  );
}

function failed(msg) {
  show(h("div", { class: "banner bad", role: "alert" }, msg), h("p", { class: "small muted" }, "No plan was activated. You can close this tab and try again from the extension."));
}

function loadScript(src) {
  return new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = src;
    s.onload = resolve;
    s.onerror = () => reject(new Error("could not load the payment form"));
    document.head.append(s);
  });
}

async function main() {
  if (!paymentId || !token) return failed("This checkout link is incomplete.");
  let s;
  try {
    s = await post("/api/v1/checkout/session", { paymentId, token });
  } catch (e) {
    return failed(e.message);
  }
  if (s.status === "paid") return done({ plan: s.plan.name, id: s.paymentId });
  if (s.status !== "created") return failed(`This payment is ${s.status}. Start a new purchase from the extension.`);

  if (s.provider === "dev") {
    const err = h("p", { class: "error", role: "alert" });
    const act = async (outcome) => {
      err.textContent = "";
      try {
        const p = await post("/api/v1/checkout/dev-complete", { paymentId, token, outcome });
        if (p.status === "paid") done(p);
        else failed("The test payment was declined.");
      } catch (e) {
        err.textContent = e.message;
      }
    };
    return show(
      h("h2", {}, "Complete your purchase"),
      summary(s),
      h("div", { class: "banner warn" }, "Development test payment: no payment provider is configured on this server, so no money is charged. This option does not exist in production."),
      err,
      h("div", { class: "row-actions", style: "display:flex;flex-wrap:wrap;gap:8px" }, h("button", { class: "btn btn-primary", onclick: () => act("paid") }, "Simulate successful payment"), h("button", { class: "btn", onclick: () => act("failed") }, "Simulate declined payment")),
    );
  }

  // Razorpay Checkout.
  const err = h("p", { class: "error", role: "alert" });
  const pay = h("button", { class: "btn btn-primary", style: "width:100%" }, `Pay ${money(s.amount, s.currency)}`);
  // Razorpay test keys (rzp_test_…) never charge money: say so, with the sandbox's test card.
  const sandbox = /^rzp_test_/.test(s.keyId ?? "")
    ? h("div", { class: "banner warn" }, "Test mode (Razorpay sandbox): no real money is charged. Pay with a test card such as 4111 1111 1111 1111, any future expiry date and any CVV, or the test UPI ID success@razorpay.")
    : null;
  show(h("h2", {}, "Complete your purchase"), summary(s), ...(sandbox ? [sandbox] : []), err, pay, h("p", { class: "small muted", style: "margin-top:10px" }, "Payments are processed by Razorpay. SpiderNetra never sees your card or bank details."));
  try {
    await loadScript("https://checkout.razorpay.com/v1/checkout.js");
  } catch (e) {
    err.textContent = e.message;
    pay.disabled = true;
    return;
  }
  const rzp = new window.Razorpay({
    key: s.keyId,
    order_id: s.orderId,
    amount: s.amount,
    currency: s.currency,
    name: "SpiderNetra",
    description: `${s.plan.name} plan`,
    prefill: { email: s.email, name: s.name },
    theme: { color: "#b3122e" },
    handler: async (resp) => {
      show(h("p", { class: "muted" }, "Verifying your payment…"));
      try {
        done(await post("/api/v1/checkout/verify", { paymentId, token, razorpayOrderId: resp.razorpay_order_id, razorpayPaymentId: resp.razorpay_payment_id, razorpaySignature: resp.razorpay_signature }));
      } catch (e) {
        failed(`We could not verify the payment: ${e.message}. If money was taken, it will be confirmed automatically or refunded; contact support with reference ${resp.razorpay_payment_id}.`);
      }
    },
    modal: { ondismiss: () => (err.textContent = "Payment window closed. You can try again.") },
  });
  rzp.on("payment.failed", (r) => {
    err.textContent = r.error?.description ?? "The payment failed.";
    post("/api/v1/checkout/fail", { paymentId, token, reason: (r.error?.description ?? "failed").slice(0, 300) }).catch(() => {});
  });
  pay.addEventListener("click", () => rzp.open());
}

main();
