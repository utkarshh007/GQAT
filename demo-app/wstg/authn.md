# WSTG authentication demo defects (v1.2)

All routes live in `demo-app/wstg/authn.mjs`. The scanner's authn tests discover them through the lab manifest at
`/wstg/authn.json` (a conventional in-scope JSON file), so **no shop page needs to link them**. On a real site that
path 404s and each test falls back to passive checks or an honest "not run" note. Everything is clearly fake: the only
credentials accepted are well-known demo defaults (`admin`/`admin`); no real user or real password is ever involved.

## Planted defects (must be reported)

| e2e id | Route(s) | Kind | Safety | How it is proved (safe) |
|---|---|---|---|---|
| 134 | `/wstg/authn/signin` | `default-credentials` | standard | POST of at most 3 well-known default pairs; `admin`/`admin` is accepted (stops on first hit — bounded, not brute force). |
| 135 | `/wstg/authn/lockcheck` | `weak-lockout` | standard | ≤5 wrong passwords for the test account's username are all processed (HTTP 401), with no lockout/throttle/429. |
| 136 | `/wstg/authn/private` | `auth-schema-bypass` | safe | The page returns protected content (HTTP 200) with cookies omitted instead of redirecting to login. |
| 137 | `/wstg/authn/recover` | `username-enumeration` | standard | A known username (200 "exists") and an unknown one (404 "no account") get different responses. |
| 138 | `/wstg/authn/remember` | `remember-password-insecure` | safe | A `remember` cookie is long-lived (1 year), not HttpOnly, and holds reversible account data (shape judged, value never read). |
| 139 | `/wstg/authn/statement` | `browser-cache-sensitive` | safe | A signed-in page is served `Cache-Control: public, max-age=600` instead of `no-store`. |
| 140 | `/wstg/authn/changepw` | `weak-password-policy` | standard + account | The change-password form accepts the weak password `123` (test account only). |
| 141 | `/wstg/authn/reset-questions` | `weak-security-question` | safe | The reset page offers weak questions ("favourite colour", "pet's name"). |
| 142 | `/wstg/authn/forgot` | `insecure-password-reset` | safe | Reveals account existence, uses a short numeric token in the URL, and needs no current password (token judged by shape). |
| 143 | `/wstg/authn/mobile-api` | `alt-channel-weak-auth` | safe | A legacy mobile login advertises weaker controls (GET credentials, no CSRF, no lockout). |

`default-credentials`, `weak-lockout`, `username-enumeration` and `weak-password-policy` need **standard** safety (they
submit). `weak-lockout` and `weak-password-policy` additionally need a configured **test account** (the default e2e has
one member account, so they run). The rest are **safe**. All ten kinds are reached by the default e2e. No authn kind
needs `full`.

## Traps (safe look-alikes — must NOT be reported)

| id | Route(s) | Looks like | Why it is safe |
|---|---|---|---|
| 130 | `/wstg/authn/hardsignin` | Default credentials | Rejects every default pair (HTTP 401). |
| 131 | `/wstg/authn/glockcheck` | Weak lockout | Locks the account (HTTP 429) after 3 failures. |
| 132 | `/wstg/authn/guarded` | Auth schema bypass | Redirects to the sign-in page (HTTP 302) when there is no session. |
| 133 | `/wstg/authn/grecover` | Username enumeration | Returns one identical generic message for any username. |

Each trap is listed **first** in its manifest list, so the scanner must reject it before reaching the real defect.
