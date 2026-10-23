# WSTG client-side demo defects (v1.2)

All routes live in `demo-app/wstg/client.mjs`. The scanner's client-side tests discover them through the lab manifest
at `/wstg/client.json` (a conventional in-scope JSON file), so **no shop page needs to link them**. On a real site that
path 404s and the tests fall back to discovered pages/parameters only. Every value is clearly fake; nothing executes
attacker script, opens a real socket, or leaves the origin. Proof is always an inert marker (a benign `<b data-nsp>`, an
inert CSS custom property, an in-scope marker URL) confirmed in the live DOM, or a source→sink flow read from the page's
own script text.

## Planted defects (must be reported)

| e2e id | Route | Kind | How it is proved (safe) |
|---|---|---|---|
| 100 | `/wstg/client/html?msg=` | `html-injection` | A benign `<b data-nsp>` marker in `msg` becomes a real element in the live DOM (non-script markup, unescaped). |
| 101 | `/wstg/client/domxss` | `dom-xss` | Inline script flows `location.hash` → `innerHTML`; a benign hash marker is then reflected into the DOM. No script runs. |
| 102 | `/wstg/client/iframe?src=` | `iframe-injection` | The `src` parameter becomes an `<iframe>` source; an in-scope marker URL is confirmed as the frame src. |
| 103 | `/wstg/client/credirect` | `client-url-redirect` | Inline script passes `location.hash` into `location.assign()`; an in-scope marker target is observed being used. |
| 104 | `/wstg/client/css?color=` | `css-injection` | `color` is reflected into a `style=` attribute; an inert `--nsp-*` custom property injected through it takes effect. |
| 105 | `/wstg/client/resource?asset=` | `client-resource-manipulation` | `asset` builds a `<link>` stylesheet URL; an in-scope marker `.css` is confirmed as a loaded resource. |
| 106 | `/wstg/client/websocket` | `websocket-insecure` | The page references an unencrypted `ws://` endpoint (guarded so no socket opens). Observational. |
| 107 | `/wstg/client/postmessage` | `postmessage-insecure` | A `message` handler with no `event.origin` check, plus a `postMessage(…, '*')` wildcard send. Static. |
| 108 | `/wstg/client/storage` | `web-storage-sensitive` | `localStorage` holds PII (email, full name, postal address). Classified in-page; only key + kind reported, never values. |

The `dom-xss`, `client-url-redirect` and `client-resource-manipulation` checks are honest source→sink heuristics
(marker/observation-confirmed where a browser can). `websocket-insecure` is passive/observational: a browser cannot
verify the server's Origin check, and `ws://` on this HTTP demo is read statically from the page's own script.

## Traps (safe look-alikes — must NOT be reported)

| id | Route | Looks like | Why it is safe |
|---|---|---|---|
| 110 | `/wstg/client/htmlsafe?msg=` | HTML injection | The reflection is HTML-escaped, so the marker is shown as text and never becomes an element. |
| 111 | `/wstg/client/domsafe` | DOM-based XSS | The same `location.hash` source is written with the safe `textContent` sink, not `innerHTML`. |
| 112 | `/wstg/client/iframesafe?src=` | Iframe injection | A fixed, sandboxed frame; the parameter is ignored, so the marker never becomes a frame src. |
| 113 | `/wstg/client/credirectsafe` | Client URL redirect | The script never reads the fragment; it only knows a fixed internal path. |
| 114 | `/wstg/client/csssafe?color=` | CSS injection | Only an allow-listed colour word is used; anything else falls back to a safe default. |
| 115 | `/wstg/client/resourcesafe?asset=` | Resource manipulation | A fixed stylesheet is loaded; the parameter is ignored. |
| 116 | `/wstg/client/websocketsafe` | Insecure WebSocket | The code uses the encrypted `wss://` scheme. |
| 117 | `/wstg/client/postmessagesafe` | Insecure postMessage | The handler checks `event.origin` and the send names a specific target origin. |

Each trap is listed **first** in its manifest technique list, so the scanner must reject it before reaching the real
defect. The storage page also stores `theme=dark` and `cart_count=3` (non-sensitive) and no login token, so neither is
reported as sensitive PII.
