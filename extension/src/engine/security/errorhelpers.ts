// Pure, unit-tested recognition of revealing error pages and verbose error bodies for the error-handling WSTG tests.
// These only match well-known framework/stack-trace signatures in a response body; they never store secret values.

/** A detailed framework/debug error page (not a plain, friendly error). Returns the framework label, or null. */
const FRAMEWORK_ERROR: { label: string; re: RegExp }[] = [
  { label: "a Werkzeug/Flask debug page", re: /Werkzeug Debugger|werkzeug\.exceptions|Traceback \(most recent call last\)[\s\S]*File "/ },
  { label: "a Django debug page", re: /DisableableAdmin|You're seeing this error because you have `DEBUG = True`|django\.core\.handlers|Request Method:[\s\S]*Django Version:/ },
  { label: "a Ruby on Rails error page", re: /ActionController::|Rails\.application|app\/controllers\/|activerecord \(/ },
  { label: "a Symfony/Whoops error page", re: /Symfony\\Component|Whoops\\|Stack trace:[\s\S]*#0 \//, },
  { label: "an ASP.NET detailed error", re: /Server Error in '\/' Application|ASP\.NET is configured to show verbose|\[HttpException|System\.Web\.|Microsoft\.AspNetCore\.Diagnostics/ },
  { label: "an Express/Node stack trace", re: /at Layer\.handle|node_modules\/express\/lib\/|at Object\.<anonymous> \([^)]*\.js:\d+:\d+\)/ },
];
export function frameworkErrorPage(body: string): string | null {
  const b = body.slice(0, 20000);
  for (const f of FRAMEWORK_ERROR) if (f.re.test(b)) return f.label;
  return null;
}

/** Technical detail leaked in a response body: a stack trace, a server file path, or a software version banner. A
 * server path must stand on its own: "/app/x.js" inside a URL ("/_next/static/chunks/app/layout-1a2b.js") is a public
 * script address, not the server's file system. */
const VERBOSE_LEAK: { what: string; re: RegExp }[] = [
  { what: "a stack trace", re: /Traceback \(most recent call last\)|at [\w$.<>]+ \([^)]*:\d+:\d+\)|Exception in thread|[\w.]+Exception:[\s\S]{0,40}\n?\s*at /, },
  { what: "a server file path", re: /((?<![\w./:%-])\/(srv|var\/www|home|usr\/local|opt|app)\/[\w./-]+\.(js|ts|py|rb|php|java|go)\b)|((?<![\w/])[A-Za-z]:\\[\w\\.-]+\.(cs|aspx|js))/ },
  { what: "a software version", re: /\b(node(\.js)?\s*v?\d+\.\d+|PHP\/\d+\.\d+|nginx\/\d+\.\d+|Apache\/\d+\.\d+|Python\/\d+\.\d+|OpenSSL\/\d+|Express\/\d+|Rails \d+\.\d+)/ },
];
// A built asset's name ends in a content hash: a bundle served to every visitor, never a source file on the server.
const HASHED_ASSET = /[-.][0-9a-f]{8,}\.(js|css)$/i;

/** What a reader of the response sees: for an HTML page, its text without scripts, styles and tag attributes (asset
 * URLs and inline bundles are public by design). Other bodies (JSON, plain text) are read as they are. */
export function readableBody(body: string): string {
  const b = body.slice(0, 200000);
  if (!/<(html|!doctype|body|head)\b/i.test(b.slice(0, 3000))) return b.slice(0, 20000);
  return b
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]*>/g, " ")
    .replace(/&[#\w]+;/g, " ")
    .slice(0, 20000);
}

export function verboseLeak(body: string): { what: string; phrase: string } | null {
  const b = readableBody(body);
  for (const v of VERBOSE_LEAK) {
    const re = new RegExp(v.re.source, "g");
    for (let m = re.exec(b); m; m = re.exec(b)) {
      if (v.what === "a server file path" && HASHED_ASSET.test(m[0])) continue;
      return { what: v.what, phrase: m[0].slice(0, 90) };
    }
  }
  return null;
}
