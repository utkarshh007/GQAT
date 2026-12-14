// Payment providers for self-serve plan purchases. The browser never decides that a payment succeeded: the server
// verifies Razorpay's payment signature (HMAC-SHA256 of "order_id|payment_id" with the key secret) or a signed
// webhook (HMAC-SHA256 of the raw body with the webhook secret). Secrets come only from the server environment.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export interface PaymentProvider {
  readonly name: "razorpay" | "dev";
  /** The public key the checkout page needs (Razorpay key id); never a secret. */
  readonly publicKey: string | null;
  createOrder(p: { amount: number; currency: string; receipt: string; notes: Record<string, string> }): Promise<{ orderId: string }>;
  verifyPayment(p: { orderId: string; paymentId: string; signature: string }): boolean;
  verifyWebhook(rawBody: string, signature: string): boolean;
}

export type PaymentConfig = {
  provider?: string;
  razorpayKeyId?: string;
  razorpayKeySecret?: string;
  razorpayWebhookSecret?: string;
  production?: boolean;
};

function hmacHex(secret: string, data: string): string {
  return createHmac("sha256", secret).update(data, "utf8").digest("hex");
}

function safeEqualHex(a: string, b: string): boolean {
  if (!/^[0-9a-f]+$/i.test(a) || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

export class RazorpayProvider implements PaymentProvider {
  readonly name = "razorpay" as const;
  readonly publicKey: string;
  private readonly secret: string;
  private readonly webhookSecret: string | undefined;
  private readonly fetchFn: typeof fetch;

  constructor(keyId: string, keySecret: string, webhookSecret: string | undefined, fetchFn: typeof fetch = fetch) {
    this.publicKey = keyId;
    this.secret = keySecret;
    this.webhookSecret = webhookSecret;
    this.fetchFn = fetchFn;
  }

  async createOrder(p: { amount: number; currency: string; receipt: string; notes: Record<string, string> }): Promise<{ orderId: string }> {
    const r = await this.fetchFn("https://api.razorpay.com/v1/orders", {
      method: "POST",
      headers: { Authorization: `Basic ${Buffer.from(`${this.publicKey}:${this.secret}`).toString("base64")}`, "Content-Type": "application/json" },
      body: JSON.stringify({ amount: p.amount, currency: p.currency, receipt: p.receipt.slice(0, 40), notes: p.notes }),
      signal: AbortSignal.timeout(15_000),
    });
    const body = (await r.json().catch(() => ({}))) as { id?: string; error?: { description?: string } };
    if (!r.ok || typeof body.id !== "string") throw new Error(`Razorpay order failed (${r.status}): ${body.error?.description ?? "no details"}`);
    return { orderId: body.id };
  }

  verifyPayment(p: { orderId: string; paymentId: string; signature: string }): boolean {
    return safeEqualHex(p.signature, hmacHex(this.secret, `${p.orderId}|${p.paymentId}`));
  }

  verifyWebhook(rawBody: string, signature: string): boolean {
    if (!this.webhookSecret) return false;
    return safeEqualHex(signature, hmacHex(this.webhookSecret, rawBody));
  }
}

/**
 * Development only: orders are created locally and the checkout page offers "simulate success / failure". It signs
 * its own results with a per-process secret so the same verification path runs. Refused in production.
 */
export class DevProvider implements PaymentProvider {
  readonly name = "dev" as const;
  readonly publicKey = null;
  readonly secret = randomBytes(32).toString("hex");
  private n = 0;

  async createOrder(): Promise<{ orderId: string }> {
    return { orderId: `dev_order_${Date.now().toString(36)}_${++this.n}` };
  }

  sign(orderId: string, paymentId: string): string {
    return hmacHex(this.secret, `${orderId}|${paymentId}`);
  }

  verifyPayment(p: { orderId: string; paymentId: string; signature: string }): boolean {
    return safeEqualHex(p.signature, this.sign(p.orderId, p.paymentId));
  }

  verifyWebhook(): boolean {
    return false;
  }
}

/** The configured provider, or null when payments are not configured (purchases then answer 503). */
export function createPaymentProvider(c: PaymentConfig): PaymentProvider | null {
  if (c.provider === "razorpay") {
    if (!c.razorpayKeyId || !c.razorpayKeySecret) throw new Error("PAYMENT_PROVIDER=razorpay needs RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET");
    // Live keys charge real money: only a production server may use them (test keys are rzp_test_…).
    if (/^rzp_live_/.test(c.razorpayKeyId) && !c.production) throw new Error("live Razorpay keys (rzp_live_…) need NODE_ENV=production. Use Test Mode keys (rzp_test_…) for development");
    return new RazorpayProvider(c.razorpayKeyId, c.razorpayKeySecret, c.razorpayWebhookSecret);
  }
  if (c.provider === "dev") {
    if (c.production) throw new Error("PAYMENT_PROVIDER=dev is refused when NODE_ENV=production");
    return new DevProvider();
  }
  return null;
}
