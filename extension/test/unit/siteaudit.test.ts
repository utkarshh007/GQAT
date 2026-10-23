import assert from "node:assert/strict";
import { test } from "node:test";
import { classifyPolicyLink, compareBrowserView, consentButtons, inconsistentRegions, isHomeLink, layoutProblems, listUrls, looksLikeRobots, parseRobots, robotsBlocksAll, sensitiveDisallows, titleProblems, trackerOf, unsupportedBrowserText, USER_AGENTS, type Region } from "../../src/engine/siteaudit.ts";

test("titles: missing, duplicates (case-insensitive) and odd lengths", () => {
  const t = titleProblems([
    { url: "/a", title: "Acme Shop" },
    { url: "/b", title: " acme  shop " },
    { url: "/c", title: "" },
    { url: "/d", title: "Gallery · Acme Shop" },
    { url: "/e", title: "x".repeat(80) },
  ]);
  assert.deepEqual(t.missing, ["/c"]);
  assert.deepEqual(t.duplicates, [{ title: "Acme Shop", urls: ["/a", "/b"] }]);
  assert.deepEqual(
    t.length.map((x) => x.url),
    ["/a", "/b", "/e"],
  );
});

test("robots.txt parsing: groups, sitemaps, block-all and sensitive paths", () => {
  const r = parseRobots("# hi\nUser-agent: *\nDisallow: /admin\nDisallow: /backup/\nAllow: /public\n\nUser-agent: badbot\nUser-agent: worse\nDisallow: /\nSitemap: https://a.test/sitemap.xml\n");
  assert.equal(r.groups.length, 2);
  assert.deepEqual(r.groups[1]!.agents, ["badbot", "worse"]);
  assert.deepEqual(r.sitemaps, ["https://a.test/sitemap.xml"]);
  assert.equal(robotsBlocksAll(r), false);
  assert.deepEqual(sensitiveDisallows(r), ["/admin", "/backup/"]);
  assert.equal(robotsBlocksAll(parseRobots("User-agent: *\nDisallow: /")), true);
  assert.equal(robotsBlocksAll(parseRobots("User-agent: *\nDisallow:")), false);
});

test("an HTML page served at /robots.txt is not a robots file", () => {
  assert.equal(looksLikeRobots("<!doctype html><html>", "text/html"), false);
  assert.equal(looksLikeRobots("User-agent: *\nDisallow:", "text/plain"), true);
  assert.equal(looksLikeRobots("hello", "text/plain"), false);
});

test("policy links are recognised by text or path", () => {
  assert.equal(classifyPolicyLink("Privacy", "https://a.test/legal/p"), "privacy");
  assert.equal(classifyPolicyLink("Data protection", "/x"), "privacy");
  assert.equal(classifyPolicyLink("Terms of use", "https://a.test/terms.html"), "terms");
  assert.equal(classifyPolicyLink("Cookie policy", "https://a.test/cookie-policy.html"), "cookie");
  assert.equal(classifyPolicyLink("More", "https://a.test/cookies/"), "cookie");
  assert.equal(classifyPolicyLink("Gallery", "https://a.test/gallery.html"), null);
});

test("trackers by host and consent buttons by label", () => {
  assert.equal(trackerOf("https://www.google-analytics.com/g/collect?v=2"), "google-analytics.com");
  assert.equal(trackerOf("https://connect.facebook.net/en_US/fbevents.js"), "connect.facebook.net");
  assert.equal(trackerOf("https://www.facebook.com/tr?id=1"), "facebook.com/tr");
  assert.equal(trackerOf("https://cdn.example.com/app.js"), null);
  assert.deepEqual(consentButtons(["Accept all", "Settings"]), { accept: ["Accept all"], reject: [] });
  assert.deepEqual(consentButtons(["Accept", "Reject all"]).reject, ["Reject all"]);
  assert.deepEqual(consentButtons(["Only necessary"]).reject, ["Only necessary"]);
});

test("user agents cover the six browsers", () => {
  assert.equal(USER_AGENTS.length, 6);
  assert.ok(USER_AGENTS.some((u) => /Firefox\//.test(u.ua)));
  assert.ok(USER_AGENTS.some((u) => /Edg\//.test(u.ua)));
  assert.equal(USER_AGENTS.filter((u) => u.mobile).length, 2);
});

test("unsupported-browser messages are recognised", () => {
  assert.match(unsupportedBrowserText("Sorry!\nYour browser is not supported. Please use Google Chrome.")!, /not supported/);
  assert.ok(unsupportedBrowserText("Please upgrade your browser to continue"));
  assert.equal(unsupportedBrowserText("We support every browser."), null);
});

test("browser comparison: blocked vs different", () => {
  const base = { status: 200, title: "Home", textLength: 1000, exceptions: [], unsupported: null };
  assert.ok(compareBrowserView(base, { ...base, unsupported: "Your browser is not supported" }).blocked);
  assert.match(compareBrowserView(base, { ...base, status: 403 }).blocked!, /403/);
  assert.deepEqual(compareBrowserView(base, { ...base }).differences, []);
  assert.equal(compareBrowserView(base, { ...base, textLength: 100, exceptions: ["TypeError: x"] }).differences.length, 2);
});

test("logo home links", () => {
  assert.equal(isHomeLink("https://a.test/", "https://a.test/"), true);
  assert.equal(isHomeLink("/index.html", "https://a.test/"), true);
  assert.equal(isHomeLink("https://a.test/app/home", "https://a.test/app/"), true);
  assert.equal(isHomeLink("https://a.test/about", "https://a.test/"), false);
  assert.equal(isHomeLink("https://other.test/", "https://a.test/"), false);
});

const region = (left: number, right: number, extra: Partial<Region> = {}): Region => ({ left, right, top: 0, bottom: 60, height: 60, links: [], overflow: [], ...extra });

test("header/footer alignment problems", () => {
  const ok = { width: 1366, viewportHeight: 768, docHeight: 768, header: region(0, 1366), footer: region(0, 1366, { top: 700, bottom: 768 }) };
  assert.deepEqual(layoutProblems(ok), []);
  assert.match(layoutProblems({ ...ok, footer: region(120, 1366, { top: 700, bottom: 768 }) })[0]!, /120 px on the left/);
  assert.match(layoutProblems({ ...ok, footer: region(0, 1366, { top: 400, bottom: 460 }) })[0]!, /gap below/);
  assert.match(layoutProblems({ ...ok, header: region(0, 1366, { overflow: ['nav "x" reaches 0–1500 px'] }) })[0]!, /sticks out of the header/);
  assert.match(layoutProblems({ ...ok, header: region(0, 1500), footer: region(0, 1500, { top: 700, bottom: 768 }) })[0]!, /wider than the window/);
});

test("inconsistent headers: links and height compared with the majority", () => {
  const usual = ["Home", "Gallery", "Search"];
  const d = inconsistentRegions([
    { url: "/a", links: usual, height: 60 },
    { url: "/b", links: usual, height: 60 },
    { url: "/c", links: ["Home", "Gallery", "Admin"], height: 60 },
    { url: "/d", links: usual, height: 140 },
    { url: "/e", links: null, height: 0 },
  ]);
  assert.equal(d.length, 2);
  assert.deepEqual(d[0], { url: "/c", missing: ["search"], extra: ["admin"] });
  assert.deepEqual(d[1]!.height, { mine: 140, usual: 60 });
});

test("listUrls shortens long lists", () => {
  assert.equal(listUrls(["a", "b"]), "a, b");
  assert.equal(listUrls(["a", "b", "c"], 2), "a, b and 1 more");
});
