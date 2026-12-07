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
const portal = new Portal(store.db, {
  payments,
  allowPrivateTargets: config.allowPrivateTargets && !config.production,
  envMail: config.mail,
  envNotifyEmail: config.notifyEmail,
  settingsKey: config.settingsKey,
});
// The SMTP configuration is read again for every message, so a change in the portal applies without a restart,
// and every attempt is recorded in the mail log the portal shows.
const mailer = createMailer(() => portal.mailConfig(), { log, record: (r) => portal.recordMail(r) });
const notifier = createNotifier(mailer, () => {
  const n = portal.mailNotifications();
  return { operator: n.operator, notices: n.notices, portalUrl: config.portalOrigin ? `${config.portalOrigin}/portal` : undefined };
});
const server = createApp({ config, store, brain, log, portal, notifier, mailer });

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
    email: describeMail(),
    privateTargets: config.allowPrivateTargets && !config.production,
    corsExtensionIds: config.allowedExtensionIds.length > 0 ? config.allowedExtensionIds.length : "any",
  });
});

/** What the start-up line says about email: the server in force and where the settings came from. */
function describeMail(): string {
  const cfg = portal.mailConfig();
  const source = portal.settings.source();
  if (!cfg) return `off (configure it in the portal under Settings -> Email${source === "none" ? ", or set SMTP_HOST, SMTP_USER and SMTP_PASS" : ""})`;
  const n = portal.mailNotifications();
  return `on (${cfg.host}:${cfg.port} ${cfg.security}, from ${cfg.fromEmail}, notices to ${n.operator || "nobody"}, settings from the ${source})`;
}

const shutdown = () => {
  server.close(() => {
    store.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
