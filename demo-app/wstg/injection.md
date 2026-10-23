# WSTG injection-area demo defects (v1.2)

All routes live in `demo-app/wstg/injection.mjs`. The scanner's injection tests discover them through the lab
manifest at `/wstg/injection.json` (a conventional in-scope JSON file), so **no shop page needs to link them**. On a
real site that path 404s and the tests fall back to discovered parameters only. Every value is clearly fake; nothing
runs a real OS command, reads a real file, or performs real request smuggling.

## Planted defects (must be reported)

| e2e id | Route | Kind | How it is proved (safe) |
|---|---|---|---|
| 40 | `/wstg/inj/items?id=` | `sql-injection` | Boolean-based blind: `' OR '1'='1` returns all products, `' AND '1'='2` returns none — a stable, repeatable content-length difference. |
| 41 | `/wstg/inj/account?user=` | `nosql-injection` | Operator bypass: a `user[$ne]` key returns every account (filter bypass signal). |
| 42 | `/wstg/inj/ping?host=` | `command-injection` | Timing: a benign `;sleep` separator adds ~900 ms, measured over several samples. No command runs. |
| 43 | `/wstg/inj/download?file=` | `file-inclusion` | A `../` traversal to `/etc/passwd` returns fake `root:x:0:0:` lines (matched by signature, never stored). |
| 44 | `/wstg/inj/fetch?url=` | `ssrf` | The server fetches the in-scope marker `/wstg/inj/ssrf-marker` and echoes `NSP-SSRF-REACHED`. Only a loopback marker is targeted. |
| 45 | `/wstg/inj/dir?user=` | `ldap-injection` | LDAP metacharacters surface a `LDAP: error code 32` directory error. |
| 46 | `/wstg/inj/xpath?q=` | `xpath-injection` | A quote surfaces an `org.jaxen.XPathSyntaxException`. |
| 47 | `/wstg/inj/orm?sort=` | `orm-injection` | A quote/brace surfaces a `SequelizeDatabaseError` (ORM-specific; distinct from the plain SQL-error check). |
| 48 | `/wstg/inj/ssi?name=` | `ssi-injection` | An inert `<!--#echo var="NSP_SSI" -->` directive is evaluated to `NSP-SSI-EVALUATED`. |
| 49 | `/wstg/inj/setlang?lang=` | `http-response-splitting` | An encoded CRLF writes a new `x-nsp-split` response header. Only a benign marker header is injected. |
| 50 | `/wstg/inj/hpp?color=` | `parameter-pollution` | Duplicate `color` params are handled inconsistently (both values reflected). |
| 51 | `/wstg/inj/xml` (POST) | `xxe` | A benign internal entity (`<!ENTITY nsp "…">`) is expanded in the reply. Needs standard safety. A mismatched tag also triggers `xml-injection`. |

Detection-only / honest-heuristic kinds with no planted defect (they rarely fire and say so in the finding/notes):
`http-smuggling` (ambiguous `Transfer-Encoding`+`Content-Length` heuristic — a browser cannot send the malformed
requests), `host-header-injection` (a browser/CDP cannot override the `Host` header).

## Traps (safe look-alikes — must NOT be reported)

| id | Route | Looks like | Why it is safe |
|---|---|---|---|
| 60 | `/wstg/inj/search?term=` | SQL injection | Literal string search: the true/false boolean payloads return the same (empty) result, so no differential. |
| 61 | `/wstg/inj/safefetch?url=` | SSRF | Allow-listed fetcher: it never reaches the marker, so no proof of a server-side fetch. |
| 62 | `/wstg/inj/echo-ssi?name=` | SSI injection | The directive is HTML-escaped and shown literally, never evaluated. |

Traps 60 and 61 are listed first in their manifest technique lists, so the scanner must reject them before reaching
the real defect (40 and 44).
