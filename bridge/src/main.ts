// SpiderNetra Bridge: the companion program the Firefox extension starts through native messaging. The extension runs
// the SpiderNetra engine; the Bridge gives it a page to test: a dedicated Firefox window it drives over WebDriver BiDi,
// translating the engine's DevTools commands (see shim.ts).
//
// Messages (native messaging: a 4-byte little-endian length, then JSON):
//   in:  {id, t: "open", url}            start Firefox and open the page; answers {id, result: {}}
//        {id, t: "send", method, params} a DevTools command; answers {id, result} or {id, error}
//        {t: "close"}                     close the scan window
//        {id, t: "hello"}                 answers {id, result: {version, firefox}}
//   out: {ev, params}                     a DevTools event
//        {part: {id, i, n, data}}         a reply over 1 MB, in pieces (Firefox limits a message from the app to 1 MB)
import { Bidi } from "./bidi.ts";
import { findFirefox, launchFirefox, type RunningFirefox } from "./firefox.ts";
import { FirefoxPage } from "./shim.ts";

export const VERSION = "1.0.0";
const MAX_MESSAGE = 900_000;

let firefox: RunningFirefox | null = null;
let bidi: Bidi | null = null;
let page: FirefoxPage | null = null;

function write(msg: unknown): void {
  const json = JSON.stringify(msg);
  if (Buffer.byteLength(json) > MAX_MESSAGE && msg && typeof msg === "object" && "id" in msg) {
    const id = (msg as { id: number }).id;
    const n = Math.ceil(json.length / MAX_MESSAGE);
    for (let i = 0; i < n; i++) write({ part: { id, i, n, data: json.slice(i * MAX_MESSAGE, (i + 1) * MAX_MESSAGE) } });
    return;
  }
  const body = Buffer.from(json, "utf8");
  const head = Buffer.alloc(4);
  head.writeUInt32LE(body.length, 0);
  process.stdout.write(Buffer.concat([head, body]));
}

async function closeFirefox(): Promise<void> {
  bidi?.close();
  firefox?.stop();
  await firefox?.exited;
  firefox = null;
  bidi = null;
  page = null;
}

async function handle(m: any): Promise<void> {
  try {
    if (m.t === "hello") return write({ id: m.id, result: { version: VERSION, firefox: findFirefox() } });
    if (m.t === "close") return void (await closeFirefox());
    if (m.t === "open") {
      await closeFirefox();
      const bin = findFirefox();
      if (!bin) throw new Error("Firefox was not found. Install Firefox, or set SPIDERNETRA_FIREFOX to the path of firefox.exe.");
      firefox = await launchFirefox(bin);
      bidi = await Bidi.connect(firefox.wsUrl);
      // The tester closing the scan window ends the scan, like closing the tab in Chrome.
      bidi.onClose = () => write({ ev: "Inspector.detached", params: { reason: "target_closed" } });
      page = new FirefoxPage(bidi);
      await page.start((ev, params) => write({ ev, params }));
      if (m.url) await page.send("Page.navigate", { url: m.url });
      return write({ id: m.id, result: {} });
    }
    if (m.t === "send") {
      if (!page) throw new Error("no scan window is open");
      return write({ id: m.id, result: await page.send(m.method, m.params ?? {}) });
    }
    throw new Error(`unknown message ${m.t}`);
  } catch (e) {
    if (m.id !== undefined) write({ id: m.id, error: e instanceof Error ? e.message : String(e) });
  }
}

// Read framed messages from stdin.
let buf = Buffer.alloc(0);
process.stdin.on("data", (chunk: Buffer) => {
  buf = Buffer.concat([buf, chunk]);
  while (buf.length >= 4) {
    const len = buf.readUInt32LE(0);
    if (buf.length < 4 + len) break;
    const json = buf.subarray(4, 4 + len).toString("utf8");
    buf = buf.subarray(4 + len);
    try {
      void handle(JSON.parse(json));
    } catch {
      /* not JSON: ignore */
    }
  }
});
// The extension disconnected (Firefox closed, extension reloaded): close the scan window and exit.
process.stdin.on("end", () => void closeFirefox().finally(() => process.exit(0)));
