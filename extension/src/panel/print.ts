// Firefox's PDF page: shows one stored report so the background can save this tab with tabs.saveAsPDF (Firefox has
// no printToPDF for extensions). Opened as print.html?report=<id>; tells the background when the report, screenshots
// included, is on screen and ready to print.
import { buildHtmlReport } from "../engine/report.ts";
import type { PanelMessage, RunRecord } from "../shared/types.ts";

void (async () => {
  const reportId = new URLSearchParams(location.search).get("report") ?? "";
  const ready = (ok: boolean) => chrome.runtime.sendMessage({ type: "print-ready", reportId, ok } satisfies PanelMessage).catch(() => {});
  const rec = (await chrome.storage.local.get("report:" + reportId))["report:" + reportId] as RunRecord | undefined;
  if (!rec) {
    document.body.textContent = "This report no longer exists.";
    return void ready(false);
  }
  // The report replaces this page. Parsed, not written: nothing in it runs (the report has no scripts anyway, and
  // every value in it is escaped by buildHtmlReport).
  const doc = new DOMParser().parseFromString(buildHtmlReport(rec), "text/html");
  document.replaceChild(document.adoptNode(doc.documentElement), document.documentElement);
  // Screenshots are data URLs: wait until every one has decoded, then for the layout to settle.
  await Promise.all([...document.images].map((i) => i.complete || new Promise((r) => (i.onload = i.onerror = r))));
  await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  void ready(true);
})();
