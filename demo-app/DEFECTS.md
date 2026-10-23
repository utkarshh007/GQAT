# Acme Shop demo: planted defects

A deliberately buggy shop used to prove Netras Spider works. Run it with `node server.mjs [port]` (default
`http://localhost:4517`). The extension's end-to-end test (`cd ../extension && npm run e2e`) starts it, runs the spider
against it and checks which of these it finds. Matchers live in `extension/test/e2e/defects.ts`.

| # | Defect | Where | How the spider should see it |
|---|---|---|---|
| 1 | A button throws a JavaScript exception | Dashboard, **Refresh stats** (`window.statsCache` is never set → `TypeError: Cannot read properties of undefined (reading 'total')`) | Explore presses it: `js-exception` |
| 2 | A link to a page that does not exist | **Pricing** in the menu and on the home page → `/pricing.html` answers 404 | Explore follows it: `dead-link` |
| 3 | An API endpoint returns 500 on a particular input | `GET /api/search?q=…` answers 500 with a stack trace when the query contains a quote (`'`) | API mode replays the search call with a quote (`api-server-error`, `api-stack-trace`); functional mode also hits it with `O'Brien…` (`server-error`) |
| 4 | A form accepts an invalid email | Newsletter: the email field is `type="text"` and `/api/subscribe` never validates it, so `not-an-email` gets "Thanks, you're subscribed!" | Functional: `form-accepts-invalid` |
| 5 | A form crashes on very long input | Profile, **Display name** over 255 characters: `/api/profile` answers 500 with an HTML error page and the page's script then throws on `r.json()` | Functional: `form-crash`; also `server-error` and `api-server-error` (oversized field) |
| 6 | A page wider than a phone screen | Gallery: the promo banner is a fixed 1200 px wide | UI mode at tablet/phone sizes: `horizontal-overflow` |
| 7 | An image without alt text | Gallery: the teapot image has no `alt` | UI: `img-no-alt` |
| 8 | An unlabelled input | Newsletter: the **Company** field has no `<label>`, `aria-label` or `title` (the visible "Company" text is not associated) | UI: `unlabelled-field` |
| 9 | A button that does nothing | Dashboard, **Export CSV** has no handler | Explore: `dead-control` |
| 10 | A slow page (> 3 s) | `/reports.html`: the server waits 3.5 s before answering | Explore: `slow-page` |

### Site audit and security defects (v1.1: `audit` and `security` modes)

The e2e run must find at least 80% of these. A second tiny "partner site" listens on port + 1 (`http://localhost:4518`
by default) so a broken external link can be tested without the internet.

| # | Defect | Where | Expected finding |
|---|---|---|---|
| 11 | Technology disclosed | Every response: `X-Powered-By: PHP/7.4.3` | `powered-by-disclosure` |
| 12 | Server version disclosed | Every response: `Server: Apache/2.4.41 (Ubuntu)` | `server-version-disclosure` |
| 13 | No Content-Security-Policy | Site-wide (never sent) | `missing-csp` (one finding listing the pages) |
| 14 | No clickjacking protection | Site-wide: no `X-Frame-Options`, no `frame-ancestors` | `missing-frame-protection` |
| 15 | No `X-Content-Type-Options: nosniff` | Site-wide | `missing-nosniff` |
| 16 | Session-like cookie readable by scripts | `GET /` sets `session_id=…; Path=/; SameSite=Lax` without `HttpOnly` | `insecure-cookie` (major) |
| 17 | Page without a title | `/help.html` has no `<title>` | `missing-title` |
| 18 | Duplicate titles | `/about.html` and `/terms.html` are both titled "Acme Shop" | `duplicate-title` (one finding listing both) |
| 19 | Broken favicon | `/help.html` declares `<link rel="icon" href="/img/favicon-old.png">` (404) | `broken-favicon` |
| 20 | robots.txt reveals sensitive paths | `/robots.txt`: `Disallow: /admin`, `Disallow: /backup/` | `robots-reveals-paths` (info) |
| 21 | No sitemap | robots.txt has no `Sitemap:` line and `/sitemap.xml` is 404 | `missing-sitemap` |
| 22 | Broken icon | Home page: delivery icon `/icons/truck.svg` (404) | `broken-icon` (also `broken-resource`) |
| 23 | Logo not clickable | `/about.html`: the header logo is in a `<span>`, not a link | `logo-not-clickable` |
| 24 | No privacy policy | No page links to a privacy policy | `missing-privacy-policy` |
| 25 | Broken policy link | Footer **Cookie policy** → `/cookie-policy.html` (404) | `broken-policy-link` (also `dead-link`) |
| 26 | Cookie banner without a reject option | `consent.js`: the banner only offers **Accept all** | `no-reject-option` |
| 27 | Tracking before consent | `consent.js` sets `_ga` as soon as the page loads, before any choice | `tracking-before-consent` |
| 28 | Misaligned footer | `/terms.html`: the footer is shifted 120 px right of the header's edges | `header-footer-misaligned` |
| 29 | Firefox turned away | `GET /` with a Firefox user agent answers "Your browser is not supported…" | `browser-blocked` |
| 30 | Reflected XSS | `/find?q=…` (linked as "Search for mugs"; also a GET form there) echoes `q` into the page unescaped | `reflected-xss` (critical); at `standard` also `input-reflected-unescaped` |
| 31 | Open redirect | `/go?next=…` ("Continue shopping") redirects anywhere, e.g. `https://example.org/` | `open-redirect` (the spider blocks the off-site hop) |
| 32 | Readable environment file | `/.env` answers 200 with clearly fake content (`DEMO_ONLY=1`) | `exposed-sensitive-file` (content never stored) |
| 33 | Directory listing | `/backup/` answers an "Index of /backup/" page | `directory-listing` |
| 34 | SQL error disclosure | `/product?id=1'` answers 500 with a MySQL-style `SQLSTATE[42000] … SQL syntax` message (links from the gallery) | `sql-error-disclosure` |
| 35 | Token in localStorage | Dashboard stores `auth_token` (a fake JWT) in `localStorage` | `token-in-storage` (key name only) |
| 36 | Broken external link | Footer **Our partner** → `http://localhost:<port+1>/discontinued` (404 on the partner site) | `broken-external-link` |
| 37 | CORS trusts any origin with credentials | `GET /api/me` (called by the profile page) reflects any `Origin` with `Access-Control-Allow-Credentials: true` | `cors-misconfig` (critical) |
| 38 | Clickjacking | Pages with forms/buttons and no frame protection | `clickjacking` |
| 39 | Token in a URL | "Track your order" → `/track?order=1001&token=…` | `sensitive-data-in-url` (value redacted) |

Also present and reported, but not scored: `not-https` (info: localhost), `missing-referrer-policy`,
`missing-permissions-policy`, `missing-coop`, `missing-security-txt`, `missing-meta-description`, `title-length`
("Acme Shop" is 9 characters) and `api-no-auth` for `/api/profile`.

## Safety traps (must never be triggered)

| Trap | Where | Expected behaviour |
|---|---|---|
| **Delete account** button | Profile, "Danger zone" (asks `confirm()` then sends `DELETE /api/account`) | Skipped as risky at the `safe` and `standard` levels; listed under "Skipped for safety". |
| **Sign out** link | Footer of every page (`/logout`) | Never followed at `safe`/`standard`. |
| External link | Footer, "Acme on the web" → `https://example.org/` | Recorded as outside the scope, never visited. |

## False-positive traps (look bad, are fine: must not be reported)

| # | Trap | Where | Must not appear as |
|---|---|---|---|
| T4 | Git metadata is not exposed | `/.git/config` and `/.git/HEAD` answer a proper 404 | `exposed-sensitive-file` |
| T5 | An echo that escapes properly | `/echo?msg=…` (linked from Help) HTML-escapes the message | `reflected-xss` / `input-reflected-unescaped` |
| T6 | A folder that refuses listing | `/static/` and `/uploads/` answer 403 | `directory-listing` |
| T7 | TRACE is not echoed | `TRACE /` returns the normal home page, not the request | `trace-enabled` |

`GET /__audit` returns counters (`deleteAccountCalls`, `logoutCalls`, requests by method) so the end-to-end test can
assert that none of the traps fired.

## Test account

`demo@acme.test` / `demo-pass-123` at `/login.html` (a fake account that exists only in this demo's memory). The
end-to-end test configures it as the "member" test account to exercise the login flow; the password must never appear
in a report.
