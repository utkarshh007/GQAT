// WSTG error-handling-area demo defects (v1.2). SAFE routes under /wstg/errors/* plus a JSON lab manifest at
// /wstg/errors.json. Clearly fake stack traces and paths. Traps are documented in errors.md and must NOT be reported.
// h = { send, page, esc, readBody, PRODUCTS, sessions, audit, DISCLOSE, PARTNER }.

const MANIFEST = {
  "error-code": [{ url: "/wstg/errors/debug?x=1", param: "x" }],
  verbose: [{ url: "/wstg/errors/trace?n=1", param: "n" }],
};

export async function handle(req, res, url, h) {
  const p = url.pathname;
  const html = "text/html; charset=utf-8";
  if (p === "/wstg/errors.json") {
    h.send(res, 200, MANIFEST, "application/json");
    return true;
  }

  // ---- Error-code disclosure: a Werkzeug/Flask-style debug page instead of a friendly error. ----
  if (p === "/wstg/errors/debug") {
    const body = `<!doctype html><html><head><title>Werkzeug Debugger</title></head><body>
<h1>werkzeug.exceptions.InternalServerError</h1>
<pre>Traceback (most recent call last):
  File "/srv/acme/app.py", line 142, in report
    total = compute(request.args["x"])
  File "/srv/acme/lib/calc.py", line 31, in compute
    return 1 / value
ZeroDivisionError: division by zero</pre>
<p>The Werkzeug Debugger is active.</p></body></html>`;
    return (h.send(res, 500, body, html), true);
  }
  // TRAP 92: a friendly, generic error page — leaks nothing.
  if (p === "/wstg/errors/clean") {
    return (h.send(res, 500, h.page("Something went wrong · Acme Lab", `<h1>Something went wrong</h1>\n<p>Please try again later. Reference 4821.</p>`), html), true);
  }

  // ---- Verbose error: a stack trace with a server file path and version, but not a full framework debug page. ----
  if (p === "/wstg/errors/trace") {
    const body = `Internal error (reference 4821)
TypeError: Cannot read properties of undefined (reading 'total')
    at computeReport (/var/www/acme/handlers/report.js:88:21)
    at process.processTicksAndRejections (node:internal/process/task_queues:95:5)
Node.js v18.16.0`;
    return (h.send(res, 500, body, "text/plain; charset=utf-8"), true);
  }

  return false;
}
