# WSTG crypto / transport-area demo defects (v1.2)

All routes live in `demo-app/wstg/crypto.mjs`, discovered through the lab manifest at `/wstg/crypto.json`. Secrets are
clearly fake and no real cryptography is performed (the token endpoint compares strings to simulate a padding oracle).

## Planted defects (must be reported)

| e2e id | Route | Kind | How it is proved (safe) |
|---|---|---|---|
| 80 | `/wstg/crypto/login` | `cleartext-submission` | A login form with a password field posts to `http://acme-legacy.test/login` (plain HTTP). Credential-specific, complementing v1.1 `insecure-form-action`. |
| 81 | `/wstg/crypto/transmit` | `cleartext-channel` | A `session_token` is submitted over a plain-HTTP action. Data in transit, distinct from v1.1 `sensitive-data-in-url`. |
| 82 | `/wstg/crypto/token?c=` | `padding-oracle` | A CBC-looking base64 blob: changing one byte turns a valid 200 into a `Padding is invalid` 400. Detection-only heuristic; no decryption attempted. |

`weak-cipher` has **no planted defect**: the demo runs over plain HTTP (localhost), so there is no TLS to inspect. The
test reads the TLS protocol CDP captured (`DocInfo.security.protocol`) and only fires for protocols older than TLS 1.2;
it notes that full cipher-suite enumeration needs a TLS scanner. This is the honest limitation of a browser-driven tester.

## Traps (safe look-alikes — must NOT be reported)

| id | Route | Looks like | Why it is safe |
|---|---|---|---|
| 83 | `/wstg/crypto/securelogin` | cleartext submission | The login form uses a relative `action="/login"` (not plain HTTP), so credentials are not sent in the clear. It is not in the manifest, so the scanner never flags it. |

Note: a base64 token that is **not** block-aligned (not a multiple of 16 bytes) is a natural non-fire for the
padding-oracle heuristic (`looksLikeCbcBlob` returns false), and a value whose response does not change under a
one-byte flip is rejected by `paddingOracleConfirms`.
