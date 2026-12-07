// WSTG knowledge entries for the authentication area (OWASP WSTG 04). One entry per finding kind this area emits,
// keyed by the exact kind string. Plain-English for a non-technical reader; concrete fixes.
import type { Knowledge } from "../knowledge.ts";
import { k, CWE, WSTG, CHEAT } from "./kb.ts";

export const authnKnowledge: Record<string, Knowledge> = {
  "default-credentials": k(
    "authn",
    "A built-in or demo account still uses its shipped password. We signed in with a well-known default pair (such as `admin`/`admin`) — trying only a handful of famous defaults and stopping at the first that worked, not guessing real passwords.",
    "Anyone who knows the default — and these are published in manuals and lists — gets straight in, often with administrator rights, and owns the application.",
    "Change or disable every default account before go-live, and force a password change on first use. Keep a checklist of shipped accounts (`admin`, `root`, `test`, vendor accounts) and verify none still accept their default. Add the defaults to a blocked-password list.",
    [WSTG("04-Authentication_Testing/02-Testing_for_Default_Credentials"), CHEAT("Authentication_Cheat_Sheet"), CWE(1392)],
  ),
  "sqli-auth-bypass": k(
    "authn",
    "The login can be passed without a password by typing SQL into it. We entered a generic SQL injection (such as `admin' --` or `' or 1=1--`) in the username or password box and the site signed us in, after first checking that a random wrong username and password were refused.",
    "Anyone can sign in as any user, usually the first account in the table, which is typically the administrator, without knowing a password. The same flaw normally lets an attacker read, change or delete the whole database.",
    "Never build the login query by joining the typed text into SQL. Use parameterised queries, e.g. `SELECT id, hash FROM users WHERE username = ?`, then compare the password hash in code (bcrypt/Argon2). Give the database account only the rights it needs, and log and alert on failed sign-ins that contain quotes or SQL comments.",
    [WSTG("07-Input_Validation_Testing/05-Testing_for_SQL_Injection"), CHEAT("SQL_Injection_Prevention_Cheat_Sheet"), CWE(89)],
  ),
  "weak-lockout": k(
    "authn",
    "The login lets someone keep trying passwords with no brake. We sent a few deliberately-wrong passwords for a test account and every one was processed normally — no lockout, no slow-down, no CAPTCHA (we stopped at a small, safe cap).",
    "Without a brake, attackers can guess passwords at speed (brute force and credential stuffing) until one works, taking over accounts.",
    "After a few failures, slow responses down and require a CAPTCHA or a temporary lock with a safe auto-unlock, counting by both account and IP. Prefer rate limiting plus anomaly detection over hard locks (which enable denial of service), and alert on bursts of failures.",
    [WSTG("04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism"), CHEAT("Credential_Stuffing_Prevention_Cheat_Sheet"), CWE(307)],
  ),
  "auth-schema-bypass": k(
    "authn",
    "A page that should need a login opened without one. We requested a post-login URL with no cookies and it returned the protected content instead of sending us to the sign-in page or answering \"not authorised\".",
    "Anyone can reach private pages and data just by knowing or guessing the address (forced browsing), with no account at all.",
    "Check authentication on the server for every protected route, not just by hiding links in the UI. Use a central guard/middleware that denies by default and allow-lists public pages, so a new page is protected unless explicitly opened up. Return a redirect to login or `401`/`403`.",
    [WSTG("04-Authentication_Testing/04-Testing_for_Bypassing_Authentication_Schema"), CHEAT("Authentication_Cheat_Sheet"), CWE(287)],
  ),
  "username-enumeration": k(
    "authn",
    "The site tells you whether a username exists. A likely-valid username and a clearly-invalid one got different answers (a different message, status or timing), such as \"no such user\" versus \"wrong password\".",
    "Attackers can build a list of real accounts before attacking them, making password guessing and phishing far more effective.",
    "Give one identical response whether or not the account exists, on login, registration and password reset (for example, always \"if that account exists, we've emailed a link\"). Keep the response time constant, and rate-limit these endpoints.",
    [WSTG("03-Identity_Management_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account"), CHEAT("Authentication_Cheat_Sheet"), CWE(204)],
  ),
  "remember-password-insecure": k(
    "authn",
    "The \"remember me\" option leaves a long-lived login cookie that is weak — readable by page scripts (no HttpOnly), or just reversible account data rather than a random token. We judged the cookie's shape only; we never read its value.",
    "A long-lived, script-readable or guessable login cookie can be stolen (by XSS or on a shared computer) and reused to stay signed in for a long time.",
    "Make the persistent token a long random value, mark the cookie `HttpOnly`, `Secure` and `SameSite`, and store a server-side record you can revoke. Keep its lifetime modest, rotate it on use, and never encode the username/role into the token.",
    [WSTG("04-Authentication_Testing/05-Testing_for_Vulnerable_Remember_Password"), CHEAT("Session_Management_Cheat_Sheet"), CWE(539)],
  ),
  "browser-cache-sensitive": k(
    "authn",
    "A signed-in page can be saved in the browser cache. Its response does not say `Cache-Control: no-store`, so the browser (and the back button) may keep a copy on disk.",
    "At a shared or public computer, the next person can press Back or open the cache and read the previous user's private pages.",
    "Send `Cache-Control: no-store` (and `Pragma: no-cache`) on authenticated and sensitive pages so the browser keeps no copy. Apply it centrally to all logged-in responses, and avoid putting sensitive data in GET URLs that end up in history.",
    [WSTG("04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses"), CHEAT("Session_Management_Cheat_Sheet"), CWE(525)],
  ),
  "weak-password-policy": k(
    "authn",
    "The site accepts trivially weak passwords. Using a test account's own change-password form, a password of `123` was accepted with no length or complexity rule.",
    "Weak passwords are quickly guessed or cracked, and are the ones most often reused and found in breach lists, so accounts fall easily.",
    "Enforce a sensible policy server-side: a minimum length (12+), allow long passphrases, and reject common/breached passwords (check against a list such as Have I Been Pwned). Require the current password to change it, and prefer length over forced symbol rules.",
    [WSTG("04-Authentication_Testing/07-Testing_for_Weak_Password_Policy"), CHEAT("Authentication_Cheat_Sheet"), CWE(521)],
  ),
  "weak-security-question": k(
    "authn",
    "Account recovery relies on weak security questions — things like a favourite colour or a pet's name that are easy to guess or find on social media.",
    "An attacker who can answer the questions (often with a little research) resets the password and takes over the account, bypassing the real password entirely.",
    "Avoid knowledge-based questions for recovery. Prefer a one-time code sent to a verified email/phone, or an authenticator app. If questions must stay, let users write their own, require several, and treat the answers like passwords (store them hashed).",
    [WSTG("04-Authentication_Testing/08-Testing_for_Weak_Security_Question_Answer"), CHEAT("Choosing_and_Using_Security_Questions_Cheat_Sheet"), CWE(640)],
  ),
  "insecure-password-reset": k(
    "authn",
    "The password-reset flow is weak in ways we could see without abusing it: it confirms whether an account exists, uses a short/predictable reset token in the link, and/or does not require the current password. The token was judged by shape only, never recorded.",
    "A guessable or long-lived reset token, or a flow that reveals accounts, lets an attacker take over an account by resetting its password.",
    "Use a long random single-use token that expires quickly and is invalidated after use; give a generic response that does not reveal whether the account exists; build the reset link from a fixed, configured host (never the request's `Host` header); and notify the user by email on every reset.",
    [WSTG("04-Authentication_Testing/09-Testing_for_Weak_Password_Change_or_Reset_Functionalities"), CHEAT("Forgot_Password_Cheat_Sheet"), CWE(640)],
  ),
  "alt-channel-weak-auth": k(
    "authn",
    "A second way in (a mobile endpoint, an API login, or a legacy path) is protected more weakly than the main login — for example it accepts credentials over a plain GET, with no CSRF token and no lockout.",
    "Attackers go through the weakest door. A softer alternative channel undoes the protections on the main login, so accounts can be attacked there instead.",
    "Give every authentication channel the same controls: the same lockout/rate limiting, CSRF protection, HTTPS, and multi-factor rules. Inventory all login entry points (web, mobile, API, legacy) and test them to the same standard; retire old or unused ones.",
    [WSTG("04-Authentication_Testing/10-Testing_for_Weaker_Authentication_in_Alternative_Channel"), CHEAT("Authentication_Cheat_Sheet"), CWE(287)],
  ),
};
