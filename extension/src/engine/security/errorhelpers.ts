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

/** Technical detail leaked in a response body: a stack trace, a server file path, or a software version banner. */
const VERBOSE_LEAK: { what: string; re: RegExp }[] = [
  { what: "a stack trace", re: /Traceback \(most recent call last\)|at [\w$.<>]+ \([^)]*:\d+:\d+\)|Exception in thread|[\w.]+Exception:[\s\S]{0,40}\n?\s*at /, },
  { what: "a server file path", re: /(\/(srv|var\/www|home|usr\/local|opt|app)\/[\w./-]+\.(js|ts|py|rb|php|java|go))|([A-Za-z]:\\[\w\\.-]+\.(cs|aspx|js))/ },
  { what: "a software version", re: /\b(node(\.js)?\s*v?\d+\.\d+|PHP\/\d+\.\d+|nginx\/\d+\.\d+|Apache\/\d+\.\d+|Python\/\d+\.\d+|OpenSSL\/\d+|Express\/\d+|Rails \d+\.\d+)/ },
];
export function verboseLeak(body: string): { what: string; phrase: string } | null {
  const b = body.slice(0, 20000);
  for (const v of VERBOSE_LEAK) {
    const m = v.re.exec(b);
    if (m) return { what: v.what, phrase: m[0].slice(0, 90) };
  }
  return null;
}
