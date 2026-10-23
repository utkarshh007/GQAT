# WSTG business-logic demo defects (v1.2)

All routes live in `demo-app/wstg/logic.mjs`. The scanner's logic tests discover them through the lab manifest at
`/wstg/logic.json`, so **no shop page needs to link them**. On a real site that path 404s and each test degrades to
observation and an honest "not run" note. Every value used is benign (a negative quantity, a changed price of `0.01`,
an inert file marker) and every burst is bounded and paced at 4 requests/second — nothing here is destructive or a
flood.

## Planted defects (must be reported)

| e2e id | Route(s) | Kind | Safety | How it is proved (safe) |
|---|---|---|---|---|
| 173 | `/wstg/logic/cartadd` | `business-logic-validation` | standard | POST of quantity `-5` is accepted (`NSP-ACCEPTED`). |
| 174 | `/wstg/logic/apply-price` | `request-forgery-logic` | standard | A hidden price changed to `0.01` is accepted by the server (`NSP-PRICE-ACCEPTED`). |
| 175 | `/wstg/logic/basket` | `integrity-check-missing` | safe | A hidden `price`/`total` field with no integrity token, plus a third-party script with no SRI. |
| 176 | `/wstg/logic/authcheck` | `timing-leak` | safe | A valid username is ~260 ms slower than an unknown one (bounded sample, heuristic). |
| 177 | `/wstg/logic/lookup` | `rate-limit-missing` | standard | A bounded burst of 8 paced requests is never throttled (no 429). |
| 178 | `/wstg/logic/confirm` | `workflow-bypass` | standard | The final confirmation step returns success when opened directly (`NSP-CONFIRMED`). |
| 179 | `/wstg/logic/misuse` | `app-misuse-defense` | safe | Repeated odd requests all answered verbosely, with no anomaly/throttle response (observational). |
| 180 | `/wstg/logic/upload` | `unexpected-file-type-upload` | standard | A benign SVG (`diagram.svg`) is accepted where only raster images are expected. |
| 181 | `/wstg/logic/upload` | `malicious-file-upload` | standard | A file named `invoice.php` with **inert** marker content is accepted (no real webshell is sent). |
| — (182) | `/wstg/logic/coupon` | `race-condition` | **full** + account | 5 parallel redeems of a one-time coupon all succeed (non-atomic check-then-set). |

Most logic kinds are **safe** or **standard** and are reached by the default e2e (standard safety, one member account).
**`race-condition` needs the `full` safety level AND a configured test account, so the default e2e does not reach it**
— it is implemented and documented here but has no e2e matcher. Confirm it manually at `full` safety.

## Traps (safe look-alikes — must NOT be reported)

| id | Route(s) | Looks like | Why it is safe |
|---|---|---|---|
| 170 | `/wstg/logic/gcartadd` | Business-logic validation | Rejects a negative quantity (HTTP 400). |
| 171 | `/wstg/logic/glookup` | Rate-limit missing | Throttles after a few requests (HTTP 429). |
| 172 | `/wstg/logic/gconfirm` | Workflow bypass | Requires the earlier steps (HTTP 403 without the `step=done` cookie). |
| — | `/wstg/logic/gupload` | Unexpected/malicious upload | Allows only image extensions (HTTP 400 otherwise). |
| — | `/wstg/logic/gcoupon` | Race condition | Atomic check-then-set, so only one redeem succeeds. |

The `invalid`, `rate` and `workflow` manifest lists put the trap **first**, so the scanner must reject it before
reaching the real defect.
