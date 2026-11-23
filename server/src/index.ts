// Entry point: `npm start`. Reads config from the environment and starts the HTTP server.
import { createBrain } from "./brain.ts";
import { loadConfig } from "./config.ts";
import { LicenceStore } from "./licences.ts";
import { createPaymentProvider } from "./portal/payments.ts";
import { Portal } from "./portal/portal.ts";
import { createApp } from "./server.ts";
import { createMailer } from "./mailer.ts";
import { createNotifier } from "./portal/notify.ts";

const config = loadConfig();
const log = (e: Record<string, unknown>) => console.log(JSON.stringify({ t: new Date().toISOString(), ...e }));
const store = new LicenceStore(config.databasePath);
const brain = createBrain(config, { log });
const payments = createPaymentProvider({ provider: config.paymentProvider, razorpayKeyId: config.razorpayKeyId, razorpayKeySecret: config.razorpayKeySecret, razorpayWebhookSecret: config.razorpayWebhookSecret, production: config.production });
const portal = new Portal(store.db, { payments, allowPrivateTargets: config.allowPrivateTargets && !config.production });
const mailer = createMailer(config.mail, log);
const notifier = createNotifier(mailer, { operator: config.notifyEmail, portalUrl: config.portalOrigin ? `${config.portalOrigin}/portal` : undefined });
const server = createApp({ config, store, brain, log, portal, notifier });

server.requestTimeout = 60_000;
server.headersTimeout = 15_000;
server.listen(config.port, config.host, () => {
  log({
    event: "listening",
    url: `http://${config.host}:${config.port}`,
    brain: brain.name,
    model: brain.name === "claude" ? config.model : undefined,
    decideModel: brain.name === "claude" ? config.decideModel : undefined,
    payments: payments?.name ?? "off",
    email: mailer.enabled ? `on (${config.mail!.user}, notices to ${config.notifyEmail})` : "off (set SMTP_USER and SMTP_PASS)",
    privateTargets: config.allowPrivateTargets && !config.production,
    corsExtensionIds: config.allowedExtensionIds.length > 0 ? config.allowedExtensionIds.length : "any",
  });
});

const shutdown = () => {
  server.close(() => {
    store.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
