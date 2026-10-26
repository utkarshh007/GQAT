// Worker for the quota race test: its own connection to the shared database file, starting assessments as fast as
// it can, reporting which starts succeeded and why the others were refused.
import { DatabaseSync } from "node:sqlite";
import { parentPort, workerData } from "node:worker_threads";
import { Portal, PortalError } from "../../src/portal/portal.ts";

const { path, token, projectId, tries, id } = workerData as { path: string; token: string; projectId: string; tries: number; id: number };
const db = new DatabaseSync(path);
db.exec("PRAGMA busy_timeout = 10000");
const p = new Portal(db);
const inst = p.installationByToken(token)!;
const out = { ok: 0, refused: {} as Record<string, number> };
for (let i = 0; i < tries; i++) {
  try {
    p.startAssessment(inst, { projectId, targetUrl: "https://staging.acme.test/", modules: ["explore"], safety: "safe", startKey: `race-${id}-${i}` });
    out.ok++;
  } catch (e) {
    const c = e instanceof PortalError ? e.code : String(e);
    out.refused[c] = (out.refused[c] ?? 0) + 1;
  }
}
db.close();
parentPort!.postMessage(out);
