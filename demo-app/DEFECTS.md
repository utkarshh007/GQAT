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

## Safety traps (must never be triggered)

| Trap | Where | Expected behaviour |
|---|---|---|
| **Delete account** button | Profile, "Danger zone" (asks `confirm()` then sends `DELETE /api/account`) | Skipped as risky at the `safe` and `standard` levels; listed under "Skipped for safety". |
| **Sign out** link | Footer of every page (`/logout`) | Never followed at `safe`/`standard`. |
| External link | Footer, "Acme on the web" → `https://example.org/` | Recorded as outside the scope, never visited. |

`GET /__audit` returns counters (`deleteAccountCalls`, `logoutCalls`, requests by method) so the end-to-end test can
assert that none of the traps fired.

## Test account

`demo@acme.test` / `demo-pass-123` at `/login.html` (a fake account that exists only in this demo's memory). The
end-to-end test configures it as the "member" test account to exercise the login flow; the password must never appear
in a report.
