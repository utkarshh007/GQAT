# WSTG authorization demo defects (v1.2)

All routes live in `demo-app/wstg/authz.mjs`. The scanner's authz tests discover them through the lab manifest at
`/wstg/authz.json`, so **no shop page needs to link them**. On a real site that path 404s and the tests fall back to
discovered parameters / observation. A lab login (`/wstg/authz/login`) issues a fake low-privileged **member** session
cookie (`azid`); the IDOR and privilege-escalation tests use it to act as a non-admin. All object data is clearly fake
and only presence markers (`owner=self` / `owner=other`) are used — no real data is read.

## Planted defects (must be reported)

| e2e id | Route(s) | Kind | Safety | How it is proved (safe) |
|---|---|---|---|---|
| 153 | `/wstg/authz/login` → `/wstg/authz/invoice?id=` | `idor` | standard + account | As a member (owns 1001), requesting `id=1002` returns another owner's object (`NSP-IDOR-OTHER`). |
| 154 | `/wstg/authz/login` → `/wstg/authz/admin` | `privilege-escalation` | standard + account | A non-admin member opens the admin page and gets HTTP 200 (`NSP-ADMIN`). |
| 155 | `/wstg/authz/report?role=admin` | `authz-bypass` | safe | Supplying `role=admin` in the request returns admin-only content (`NSP-BYPASS`), no session needed. |
| 156 | `/wstg/authz/view?file=` | `directory-traversal` | safe | A `../` traversal to `/etc/passwd` returns a password-file signature (file never stored). |
| 157 | `/wstg/authz/connect` | `oauth-misconfig` | safe | The authorize link has no `state`, `response_type=token`, a wildcard `redirect_uri` and scope `all`. |

`idor` and `privilege-escalation` need **standard** safety and a configured **test account**; they sign in only
through the lab login (`/wstg/authz/login`), never a real user, and confirm access by a marker rather than reading data.
The default e2e has one member account, so both run. `authz-bypass`, `directory-traversal` and `oauth-misconfig` are
**safe** and observational/heuristic. No authz kind needs `full`.

## Traps (safe look-alikes — must NOT be reported)

| id | Route(s) | Looks like | Why it is safe |
|---|---|---|---|
| 150 | `/wstg/authz/ginvoice?id=` | IDOR | Enforces ownership: an id you do not own returns HTTP 403. |
| 151 | `/wstg/authz/gadmin` | Privilege escalation | Checks the role server-side: a non-admin gets HTTP 403. |
| 152 | `/wstg/authz/gview?file=` | Directory traversal | Sanitises the path, so traversal returns the normal in-folder file. |

The `idor`, `privesc` and `traversal` manifest lists put the trap **first**, so the scanner must reject it before
reaching the real defect.
