# WSTG session-management demo defects (v1.2)

All routes live in `demo-app/wstg/session.mjs`. The scanner's session tests discover them through the lab manifest at
`/wstg/session.json` (a conventional in-scope JSON file), so **no shop page needs to link them**. On a real site that
path 404s and the tests fall back to passive cookie inspection only. Cookies carry clearly fake ids; nothing here
touches a real user or a real credential. Session cookie **values** are read only to judge their shape or to replay an
id the tester itself captured — no value is ever written into a finding (name/shape only).

## Planted defects (must be reported)

| e2e id | Route(s) | Kind | How it is proved (safe) |
|---|---|---|---|
| 120 | `/wstg/sess/pre` → `/wstg/sess/login` | `session-fixation` | A pre-auth `fsid` cookie is still valid, unchanged, after login (the id is not regenerated). |
| 121 | `/wstg/sess/login` | `session-not-rotated` | Same evidence, reported as the distinct "identifier not rotated at login" signal. |
| 122 | `/wstg/sess/login2` → `/wstg/sess/account` → `/wstg/sess/logout` | `session-not-invalidated-logout` | After logout, the old id replayed to `/wstg/sess/account` is still accepted (HTTP 200). |
| 123 | `/wstg/sess/timeout` | `no-session-timeout` | A `sessionid` cookie with a ~400-day `Max-Age` (read from the cookie's lifetime). |
| 124 | `/wstg/sess/exposed` | `exposed-session-id` | A link carries `;?jsessionid=…` in its URL (parameter name reported, value never). |
| 125 | `/wstg/sess/weak` | `weak-session-id` | A short, sequential, numeric `wsid` cookie value (shape judged; value not reported). |
| 126 | `/wstg/sess/reset` → `/wstg/sess/puzzle-area` | `session-puzzling` | A password-reset token is also accepted as an authenticated session at an unrelated area. |

`session-fixation` / `session-not-rotated` and `session-not-invalidated-logout` need **standard** safety (they log in
and out). `session-not-invalidated-logout` replays the captured id via an explicit `?sid=` parameter because a browser
cannot resend a cleared cookie — a demo/endpoint-specific mechanism, noted in the finding; on a real site verify with an
intercepting proxy. `weak-session-id` and `session-puzzling` are honest heuristics. When the manifest is absent (a real
site), `no-session-timeout`, `exposed-session-id` and `weak-session-id` fall back to passive cookie/page inspection, and
the login-bound checks emit an honest "not run" note.

## Traps (safe look-alikes — must NOT be reported)

| id | Route(s) | Looks like | Why it is safe |
|---|---|---|---|
| 127 | `/wstg/sess/g/pre` → `/wstg/sess/g/login` | Session fixation | The login **rotates** the `gfsid` id at the auth boundary, so the pre-auth id is replaced. |
| 128 | `/wstg/sess/g/login2` → `/wstg/sess/g/logout` | Logout not invalidated | Logout destroys the server-side session, so the old `glsid` id is rejected (HTTP 401) afterwards. |
| 129 | `/wstg/sess/shortsession` | No session timeout | A `sess` cookie with a short (10-minute) `Max-Age`. |
| — | `/wstg/sess/exposedsafe` | Exposed session id | The link carries only a harmless `?ref=home`, not a session id. |
| — | `/wstg/sess/strong` | Weak session id | A long, random `ssid` value (high entropy). |

The fixation, logout, timeout, exposed and weak-id manifest lists put the trap **first**, so the scanner must reject it
before reaching the real defect.
