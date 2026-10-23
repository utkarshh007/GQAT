// Entry point: `npm start`. Reads config from the environment and starts the HTTP server.
import { createBrain } from "./brain.ts";
import { loadConfig } from "./config.ts";
import { LicenceStore } from "./licences.ts";
import { createApp } from "./server.ts";

const config = loadConfig();
const log = (e: Record<string, unknown>) => console.log(JSON.stringify({ t: new Date().toISOString(), ...e }));
const store = new LicenceStore(config.databasePath);
const brain = createBrain(config, { log });
const server = createApp({ config, store, brain, log });

server.requestTimeout = 60_000;
server.headersTimeout = 15_000;
server.listen(config.port, config.host, () => {
  log({
    event: "listening",
    url: `http://${config.host}:${config.port}`,
    brain: brain.name,
    model: brain.name === "claude" ? config.model : undefined,
    decideModel: brain.name === "claude" ? config.decideModel : undefined,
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
