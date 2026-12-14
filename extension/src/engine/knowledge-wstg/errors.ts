// WSTG knowledge entries for the error-handling area (OWASP WSTG 08 — Testing for Error Handling). One entry per
// finding kind this area emits, keyed by the exact kind string. Plain-English for a non-technical reader.
import type { Knowledge } from "../knowledge.ts";
import { k, CWE, WSTG, CHEAT } from "./kb.ts";

export const errorKnowledge: Record<string, Knowledge> = {
  "error-code-disclosure": k(
    "error-handling",
    "An error page showed the site's internal workings — a framework debug page or detailed error (for example from Werkzeug/Flask, Rails, Symfony, ASP.NET or an Express stack) — instead of a plain, friendly message. It is like a shop accidentally handing a customer its internal fault report.",
    "The detail (software names, versions, file paths, code snippets) hands attackers a map of the system and makes it much easier to find a way in.",
    "Show visitors a generic error page (\"Something went wrong\") and log the detail only on the server. Turn off debug mode in production (Flask `DEBUG=False`, Rails `config.consider_all_requests_local = false`, ASP.NET `<customErrors mode=\"On\">`, Express: add a catch-all error handler that hides the stack).",
    [WSTG("08-Testing_for_Error_Handling/01-Testing_for_Improper_Error_Handling"), CHEAT("Error_Handling_Cheat_Sheet"), CWE(209)],
  ),
  "verbose-error": k(
    "error-handling",
    "A response leaked technical detail such as a stack trace, server file path or software version in its body, beyond what a normal user needs. The message explained too much about how the site is built.",
    "Each leaked detail (a file path, a library version, a line of code) helps an attacker understand the system and target known weaknesses in the exact versions you run.",
    "Catch errors and return a short, generic message with a reference id. Write the full detail to server logs only. Remove version banners and stack traces from responses, and test error paths (bad input, missing fields) to confirm nothing internal is shown.",
    [WSTG("08-Testing_for_Error_Handling/02-Testing_for_Stack_Traces"), CHEAT("Error_Handling_Cheat_Sheet"), CWE(209)],
  ),
};
