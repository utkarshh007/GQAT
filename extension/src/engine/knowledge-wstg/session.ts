// WSTG knowledge entries for the session-management area (OWASP WSTG 06 — Session Management Testing). One entry per
// finding kind this area emits, keyed by the exact kind string. Plain-English for a non-technical reader; concrete fixes.
import type { Knowledge } from "../knowledge.ts";
import { k, CWE, WSTG, CHEAT, MDN } from "./kb.ts";

export const sessionKnowledge: Record<string, Knowledge> = {
  "session-fixation": k(
    "session",
    "The site let a session identifier that existed BEFORE you logged in keep working AFTER you logged in — it did not give you a fresh one at sign-in. We checked that the session cookie's value was unchanged across login. An attacker can plant a known session id in a victim's browser and inherit their logged-in session.",
    "An attacker who fixes a victim's session id (via a crafted link or a shared computer) is logged in as that victim the moment they authenticate, taking over the account.",
    "Regenerate the session identifier at every login and privilege change, discarding the old one: Express `req.session.regenerate(...)`, PHP `session_regenerate_id(true)`, Rails `reset_session`. Set cookies as `Set-Cookie: sid=…; HttpOnly; Secure; SameSite=Strict` and never accept a session id supplied in a URL.",
    [WSTG("06-Session_Management_Testing/03-Testing_for_Session_Fixation"), CHEAT("Session_Management_Cheat_Sheet"), CWE(384)],
  ),
  "session-not-rotated": k(
    "session",
    "The same session identifier was kept after authentication instead of being replaced with a new one. Rotating the id whenever your privileges change (such as logging in) is what stops a planted id from being reused. Here the pre-login id was still valid post-login.",
    "Reusing the identifier across the login boundary enables session fixation: an id known to an attacker before login keeps working afterwards, so they share the authenticated session.",
    "Issue a brand-new session identifier on every authentication and privilege change and invalidate the previous one (`req.session.regenerate()`, `session_regenerate_id(true)`, `reset_session`). Bind the session to the user only after the id has been rotated.",
    [WSTG("06-Session_Management_Testing/03-Testing_for_Session_Fixation"), CHEAT("Session_Management_Cheat_Sheet"), CWE(384)],
  ),
  "session-not-invalidated-logout": k(
    "session",
    "After logging out, the old session identifier was still accepted by an authenticated endpoint. Signing out only cleared the cookie in the browser. The server kept the session alive, so a copy of the id keeps working.",
    "Anyone who captured the session id (on a shared computer, from logs, or over the network) can keep using the account after the user believes they have safely signed out.",
    "On logout, destroy the session on the SERVER, not just the cookie: `req.session.destroy()`, `session_destroy()`, `reset_session`, and remove it from any server-side/Redis store. Then clear the cookie (`Set-Cookie: sid=; Max-Age=0`). Also expire sessions after inactivity and an absolute maximum age.",
    [WSTG("06-Session_Management_Testing/06-Testing_for_Logout_Functionality"), CHEAT("Session_Management_Cheat_Sheet"), CWE(613)],
  ),
  "no-session-timeout": k(
    "session",
    "A session or authentication cookie is set to last a very long time (an Expires/Max-Age far in the future) rather than expiring after a short idle period. A browser cannot see a server-side idle timeout, so this flags the over-long persistent cookie.",
    "A stolen or forgotten session stays valid for days or longer, widening the window for an attacker to reuse it — especially on shared or public computers.",
    "Keep session lifetimes short and enforce both an idle timeout (e.g. 15–30 minutes) and an absolute maximum on the SERVER, not just in the cookie. Prefer a session cookie with no persistent Max-Age (`Set-Cookie: sid=…; HttpOnly; Secure; SameSite=Lax`) so it clears when the browser closes.",
    [WSTG("06-Session_Management_Testing/07-Testing_Session_Timeout"), CHEAT("Session_Management_Cheat_Sheet"), CWE(613)],
  ),
  "exposed-session-id": k(
    "session",
    "A session identifier appears inside a URL on the page (for example `;jsessionid=…` or `?sid=…`) rather than only in a cookie. We report the parameter name, never the value.",
    "Session ids in URLs leak through the browser history, the `Referer` header sent to other sites, server and proxy logs, and anything the user copies, bookmarks or shares — any of which lets someone else reuse the session.",
    "Never put the session id in a URL. Keep it only in a cookie marked `HttpOnly; Secure; SameSite`. Turn off URL-based session fallback (for example Java `tracking-mode` set to `COOKIE`, PHP `session.use_only_cookies=1`, `session.use_trans_sid=0`).",
    [WSTG("06-Session_Management_Testing/04-Testing_for_Exposed_Session_Variables"), CHEAT("Session_Management_Cheat_Sheet"), CWE(598)],
  ),
  "weak-session-id": k(
    "session",
    "The session identifier's value looks weak — too short, purely numeric, sequential, or otherwise low in randomness. We judge only the shape (length, character set, rough entropy) of our own session cookie. The value is never reported.",
    "A predictable or low-entropy session id can be guessed or counted up to, letting an attacker forge another user's session and take over their account without a password.",
    "Generate session ids from a cryptographically secure random source with at least 128 bits of entropy (`crypto.randomBytes(16).toString('hex')`), and let your framework's session manager create them rather than rolling your own. Never derive an id from a counter, timestamp or user data.",
    [WSTG("06-Session_Management_Testing/01-Testing_for_Session_Management_Schema"), CHEAT("Session_Management_Cheat_Sheet"), CWE(330)],
  ),
  "session-puzzling": k(
    "session",
    "The same session/token variable is set by one entry point and then trusted by an unrelated one — for example a password-reset token that is also accepted as a logged-in session. We observed one variable being issued by a reset flow and honoured as an authenticated session elsewhere. This is a conservative heuristic.",
    "Overloading one variable across unrelated flows lets an attacker reach an authenticated state through the wrong door — gaining access without completing the real login, or escalating from a low-value token to a full session.",
    "Use separate, purpose-specific tokens for separate flows (a short-lived single-use reset token is not a session), and never promote one to another. Validate the token's type and context on the server before trusting it, and issue the session only after a successful, complete authentication.",
    [WSTG("06-Session_Management_Testing/01-Testing_for_Session_Management_Schema"), MDN("Web/HTTP/Headers/Set-Cookie"), CWE(384)],
  ),
};
