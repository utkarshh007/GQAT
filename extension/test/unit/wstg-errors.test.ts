import assert from "node:assert/strict";
import { test } from "node:test";
import { frameworkErrorPage, verboseLeak } from "../../src/engine/security/errorhelpers.ts";

const WERKZEUG = `<title>Werkzeug Debugger</title><h1>werkzeug.exceptions.InternalServerError</h1>
<pre>Traceback (most recent call last):
  File "/srv/acme/app.py", line 142, in report
ZeroDivisionError: division by zero</pre>`;

const TRACE = `Internal error (reference 4821)
TypeError: Cannot read properties of undefined (reading 'total')
    at computeReport (/var/www/acme/handlers/report.js:88:21)
Node.js v18.16.0`;

test("framework/debug error pages are recognised, friendly ones are not", () => {
  assert.match(frameworkErrorPage(WERKZEUG)!, /Werkzeug/);
  assert.equal(frameworkErrorPage("<h1>Something went wrong</h1><p>Please try again. Reference 4821.</p>"), null);
});

test("verbose error leaks: stack trace, server path, version", () => {
  const leak = verboseLeak(TRACE);
  assert.ok(leak);
  assert.equal(leak!.what, "a stack trace");
  assert.match(verboseLeak("Served by nginx/1.18.0")!.phrase, /nginx\/1\.18/);
  assert.match(verboseLeak("open /var/www/acme/handlers/report.js failed")!.what, /file path/);
  assert.equal(verboseLeak("Please try again later. Reference 4821."), null);
});
