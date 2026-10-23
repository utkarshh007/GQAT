// WSTG business-logic demo defects (v1.2). Deliberately weak but SAFE routes under /wstg/logic/* plus a JSON "lab
// manifest" at /wstg/logic.json the scanner's logic tests read. All values are benign (a negative quantity, a changed
// price of 0.01, an inert file marker); nothing destructive happens. Traps (safe look-alikes) are listed first and
// documented in logic.md. h = { send, page, esc, readBody, PRODUCTS, sessions, audit, DISCLOSE, PARTNER }.

const MANIFEST = {
  invalid: [
    { url: "/wstg/logic/gcartadd", param: "qty" }, // TRAP 170: rejects a negative quantity
    { url: "/wstg/logic/cartadd", param: "qty" },
  ],
  forgery: [{ form: "/wstg/logic/price-form", submit: "/wstg/logic/apply-price" }],
  integrity: [{ url: "/wstg/logic/basket" }],
  timing: [{ url: "/wstg/logic/authcheck", user: "admin", bad: "nsp-nobody" }],
  rate: [
    { url: "/wstg/logic/glookup", param: "q" }, // TRAP 171: throttles after a few requests
    { url: "/wstg/logic/lookup", param: "q" },
  ],
  workflow: [
    { final: "/wstg/logic/gconfirm" }, // TRAP 172: requires the earlier steps
    { final: "/wstg/logic/confirm" },
  ],
  misuse: [{ url: "/wstg/logic/misuse" }],
  upload: [{ url: "/wstg/logic/upload" }],
  race: [{ url: "/wstg/logic/coupon" }],
};

const delay = (ms) => new Promise((r) => setTimeout(r, ms));
const KNOWN_USERS = new Set(["admin", "demo", "ada", "root"]);
const IMAGE_EXT = /\.(png|jpe?g|gif|webp)$/i;
let lookupHits = 0; // process counter for the throttling trap
let couponUsed = false;
let gcouponUsed = false;

export async function handle(req, res, url, h) {
  const p = url.pathname;
  const html = "text/html; charset=utf-8";
  if (p === "/wstg/logic.json") {
    h.send(res, 200, MANIFEST, "application/json");
    return true;
  }

  // ---- Business-logic validation: a negative quantity is accepted (the trap rejects it). ----
  if (p === "/wstg/logic/cartadd" || p === "/wstg/logic/gcartadd") {
    if (req.method !== "POST") return (h.send(res, 200, h.page("Cart · Acme Lab", `<h1>Add to cart</h1>`), html), true);
    const b = await h.readBody(req);
    const qty = Number((b && b.qty) ?? 0);
    if (p === "/wstg/logic/gcartadd" && !(Number.isInteger(qty) && qty > 0)) return (h.send(res, 400, { ok: false, error: "Quantity must be a positive whole number." }), true);
    const total = (qty * 4.99).toFixed(2);
    return (h.send(res, 200, { ok: true, marker: "NSP-ACCEPTED", qty, total }), true); // VULN: no sanity check on qty
  }

  // ---- Request forgery (client-enforced value): the server trusts a changed price from the browser. ----
  if (p === "/wstg/logic/price-form") {
    return (h.send(res, 200, h.page("Checkout · Acme Lab", `<h1>Confirm purchase</h1>\n<form method="post" action="/wstg/logic/apply-price"><input type="hidden" name="price" value="29.99"><label>Qty <input name="qty" value="1"></label><button>Pay</button></form>`), html), true);
  }
  if (p === "/wstg/logic/apply-price") {
    if (req.method !== "POST") return (h.send(res, 405, { error: "POST only" }), true);
    const b = await h.readBody(req);
    const price = Number((b && b.price) ?? 0);
    return (h.send(res, 200, { ok: true, marker: "NSP-PRICE-ACCEPTED", chargedPrice: price }), true); // VULN: no server-side price check
  }

  // ---- Missing integrity: a client-controlled price with no signature, and a third-party script with no SRI. ----
  if (p === "/wstg/logic/basket") {
    return (
      h.send(
        res,
        200,
        h.page(
          "Basket · Acme Lab",
          `<h1>Your basket</h1>\n<form method="post" action="/wstg/logic/apply-price"><input type="hidden" name="price" value="29.99"><input type="hidden" name="total" value="59.98"><button>Pay</button></form>\n<script src="https://cdn.widgets.test/cart.js"></script>`,
        ),
        html,
      ),
      true
    );
  }

  // ---- Timing leak: a valid username is noticeably slower than an unknown one. ----
  if (p === "/wstg/logic/authcheck") {
    const user = (url.searchParams.get("user") || "").toLowerCase();
    if (KNOWN_USERS.has(user)) await delay(260); // only known accounts reach the (simulated) password hash
    return (h.send(res, 200, { ok: true, checked: user }), true);
  }

  // ---- Rate-limit missing: the real endpoint never throttles; the trap returns 429 after a few requests. ----
  if (p === "/wstg/logic/lookup") {
    return (h.send(res, 200, { ok: true, q: url.searchParams.get("q") || "", results: [] }), true); // VULN: unlimited
  }
  if (p === "/wstg/logic/glookup") {
    lookupHits++;
    if (lookupHits > 4) return (h.send(res, 429, { ok: false, error: "Too many requests — slow down." }), true);
    return (h.send(res, 200, { ok: true, q: url.searchParams.get("q") || "", results: [] }), true);
  }

  // ---- Workflow bypass: the final step is reachable directly; the trap requires the earlier steps. ----
  if (p === "/wstg/logic/confirm") {
    return (h.send(res, 200, h.page("Confirmed · Acme Lab", `<h1>Order confirmed</h1>\n<p>NSP-CONFIRMED Thank you, your order is placed.</p>`), html), true); // VULN: no check the cart/payment steps ran
  }
  if (p === "/wstg/logic/gconfirm") {
    const stepped = /(?:^|; )step=done/.test(req.headers.cookie || "");
    if (!stepped) return (h.send(res, 403, h.page("Not yet · Acme Lab", `<h1>Complete the earlier steps first</h1>`), html), true);
    return (h.send(res, 200, h.page("Confirmed · Acme Lab", `<h1>Order confirmed</h1>`), html), true);
  }

  // ---- Application misuse: no anomaly response / lockout, verbose echo of bad input (observational). ----
  if (p === "/wstg/logic/misuse") {
    const x = url.searchParams.get("x") || "";
    return (h.send(res, 200, h.page("Debug echo · Acme Lab", `<h1>Request accepted</h1>\n<p>NSP-NO-DEFENSE Received input "${h.esc(x)}". No anomaly detection, no lockout, no throttling applied.</p>`), html), true);
  }

  // ---- File upload: any file type/name is accepted without validation (the trap allows images only). ----
  if (p === "/wstg/logic/upload" || p === "/wstg/logic/gupload") {
    if (req.method !== "POST") return (h.send(res, 200, h.page("Upload · Acme Lab", `<h1>Upload a file</h1>\n<form method="post" action="${p}" enctype="multipart/form-data"><input type="file" name="file"><button>Upload</button></form>`), html), true);
    const b = await h.readBody(req);
    const name = String((b && b.filename) || "file.bin");
    if (p === "/wstg/logic/gupload" && !IMAGE_EXT.test(name)) return (h.send(res, 400, { ok: false, error: "Only PNG/JPG/GIF/WEBP images are allowed." }), true);
    return (h.send(res, 200, { ok: true, marker: "NSP-UPLOAD-STORED", filename: name }), true); // VULN: no extension/content validation
  }

  // ---- Race condition: a one-time coupon can be redeemed several times under concurrent requests. ----
  if (p === "/wstg/logic/coupon" || p === "/wstg/logic/gcoupon") {
    if (p === "/wstg/logic/gcoupon") {
      if (gcouponUsed) return (h.send(res, 409, { ok: false, error: "Coupon already redeemed." }), true);
      gcouponUsed = true; // atomic check-then-set: safe
      return (h.send(res, 200, { ok: true, marker: "NSP-COUPON-REDEEMED" }), true);
    }
    if (couponUsed) return (h.send(res, 409, { ok: false, error: "Coupon already redeemed." }), true);
    await delay(60); // VULN: non-atomic gap lets concurrent requests all pass the check
    couponUsed = true;
    return (h.send(res, 200, { ok: true, marker: "NSP-COUPON-REDEEMED" }), true);
  }

  return false;
}
