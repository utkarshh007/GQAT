import assert from "node:assert/strict";
import { test } from "node:test";
import { classify, extractFromScript, fingerprint, parseHtml, parseOpenApi, parseSitemap, robotsPaths } from "../../src/engine/recon.ts";

const BASE = "https://shop.example/catalog/index.html";
const SCOPE = ["https://shop.example"];

test("recon reads links, scripts, forms and the title from raw HTML", () => {
  const html = `<html><head><title> Acme
    Catalog </title><link rel="canonical" href="/catalog"><link rel="stylesheet" href="/s.css">
    <script src="/js/app.js"></script><script>var x = 1</script></head><body>
    <a href="../about.html#team">About</a><a href='https://shop.example/cart?x=1&amp;y=2'>Cart</a>
    <a href="javascript:void(0)">No</a><a href="mailto:a@b.c">Mail</a><a href=/plain>Plain</a>
    <form action="/search" method="get"><input name="q"><input type="submit" name="go"></form>
    <form method="POST"><input name="email"><textarea name="msg"></textarea><button type="submit">Send</button></form>
  </body></html>`;
  const r = parseHtml(html, BASE);
  assert.equal(r.title, "Acme Catalog");
  assert.deepEqual(r.links.sort(), ["https://shop.example/about.html", "https://shop.example/cart?x=1&y=2", "https://shop.example/catalog", "https://shop.example/plain"]);
  assert.deepEqual(r.scripts, ["https://shop.example/js/app.js"]);
  assert.deepEqual(r.forms, [
    { action: "https://shop.example/search", method: "GET", fields: ["q"] },
    { action: BASE, method: "POST", fields: ["email", "msg"] },
  ]);
});

test("recon reads sitemaps, sitemap indexes and the paths robots.txt names", () => {
  assert.deepEqual(parseSitemap("<urlset><url><loc> https://shop.example/a </loc></url><url><loc>https://shop.example/b?x=1&amp;y=2</loc></url></urlset>"), {
    urls: ["https://shop.example/a", "https://shop.example/b?x=1&y=2"],
    sitemaps: [],
  });
  assert.deepEqual(parseSitemap("<sitemapindex><sitemap><loc>https://shop.example/s1.xml</loc></sitemap></sitemapindex>"), { urls: [], sitemaps: ["https://shop.example/s1.xml"] });
  const r = robotsPaths("User-agent: *\nDisallow: /admin/\nDisallow: /*.pdf$\nAllow: /public\nDisallow: /\nDisallow:\nSitemap: https://shop.example/sitemap.xml\n");
  assert.deepEqual(r.paths, ["/admin/", "/public"]);
  assert.deepEqual(r.sitemaps, ["https://shop.example/sitemap.xml"]);
});

test("recon pulls routes and API endpoints out of JavaScript, and keeps parameterised routes as templates", () => {
  const js = `
    const routes = [{ path: "/account/orders" }, { path: "/admin/users/:id" }, { path: "/blog/[slug]" }];
    fetch("/api/v2/products?limit=10"); axios.get('/graphql');
    const u = "https://shop.example/internal/report"; const other = "https://elsewhere.example/x";
    const img = "/static/logo.png", css = "/assets/app.css", proto = "//cdn.example/lib.js", tpl = \`/x/\${id}\`;
    const rx = "/"; const words = "/ not a path"; const users = "/users/{userId}/edit";`;
  const r = extractFromScript(js, "https://shop.example/js/app.js", SCOPE);
  assert.deepEqual(r.pages.sort(), ["https://shop.example/account/orders", "https://shop.example/internal/report"]);
  assert.deepEqual(r.endpoints.sort(), ["https://shop.example/api/v2/products?limit=10", "https://shop.example/graphql"]);
  assert.deepEqual(r.templates.sort(), ["/admin/users/:id", "/blog/[slug]", "/users/{userId}/edit"]);
});

test("recon lists the operations of an OpenAPI or Swagger document", () => {
  const v3 = JSON.stringify({ openapi: "3.0.0", servers: [{ url: "/api" }], paths: { "/items": { get: {}, post: {} }, "/items/{id}": { delete: {} }, "/x": { parameters: [] } } });
  assert.deepEqual(parseOpenApi(v3, "https://shop.example/"), [
    { method: "GET", url: "https://shop.example/api/items", template: false },
    { method: "POST", url: "https://shop.example/api/items", template: false },
    { method: "DELETE", url: "https://shop.example/api/items/%7Bid%7D", template: true },
  ]);
  const v2 = JSON.stringify({ swagger: "2.0", basePath: "/v1/", paths: { "/ping": { get: {} } } });
  assert.deepEqual(parseOpenApi(v2, "https://shop.example/"), [{ method: "GET", url: "https://shop.example/v1/ping", template: false }]);
  assert.deepEqual(parseOpenApi("not json", "https://shop.example/"), []);
  assert.deepEqual(parseOpenApi(JSON.stringify({ paths: {} }), "https://shop.example/"), [], "not an API description without openapi/swagger");
});

test("recon classifies what a GET says, including soft 404s and redirects to sign-in", () => {
  const r = (status: number, size = 1000, extra: { finalUrl?: string; redirected?: boolean; error?: string } = {}) => ({ status, size, finalUrl: extra.finalUrl ?? "", redirected: !!extra.redirected, error: extra.error });
  const u = "https://shop.example/reports";
  assert.equal(classify(r(200), u), "live");
  assert.equal(classify(r(401), u), "needs-sign-in");
  assert.equal(classify(r(403), u), "forbidden");
  assert.equal(classify(r(404), u), "not-found");
  assert.equal(classify(r(410), u), "not-found");
  assert.equal(classify(r(503), u), "error");
  assert.equal(classify(r(0, 0, { error: "timed out" }), u), "error");
  assert.equal(classify(r(0, 0, { error: "risky URL" }), u), "skipped");
  assert.equal(classify(r(405), u), "live", "an API that wants another method exists");
  assert.equal(classify(r(200, 900, { redirected: true, finalUrl: "https://shop.example/login?next=/reports" }), u), "needs-sign-in");
  assert.equal(classify(r(200, 900, { redirected: true, finalUrl: "https://shop.example/login" }), "https://shop.example/login"), "live", "the login page itself is live");
  // A server that answers 200 with the same page for anything: same size as the "not here" answer → not found.
  const soft = { status: 200, size: 5120, finalUrl: "https://shop.example/gqat-recon-x-not-here" };
  assert.equal(classify(r(200, 5130), u, soft), "not-found");
  assert.equal(classify(r(200, 9000), u, soft), "live");
  // A server that redirects everything unknown to the home page.
  const home = { status: 200, size: 4000, finalUrl: "https://shop.example/" };
  assert.equal(classify(r(200, 7000, { redirected: true, finalUrl: "https://shop.example/" }), u, home), "not-found");
});

test("recon names the technology it can see", () => {
  const t = fingerprint({ server: "nginx/1.25", "x-powered-by": "Express" }, '<meta name="generator" content="WordPress 6.4"><script id="__NEXT_DATA__"></script><link href="/wp-content/x.css">');
  assert.deepEqual(t, ["Server: nginx/1.25", "Powered by: Express", "Generator: WordPress 6.4", "Next.js", "WordPress"]);
});
