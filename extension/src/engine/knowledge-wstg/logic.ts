// WSTG knowledge entries for the business-logic area (OWASP WSTG 10, plus file upload). One entry per finding kind
// this area emits, keyed by the exact kind string. Plain-English for a non-technical reader; concrete fixes.
import type { Knowledge } from "../knowledge.ts";
import { k, CWE, WSTG, CHEAT, MDN } from "./kb.ts";

export const logicKnowledge: Record<string, Knowledge> = {
  "business-logic-validation": k(
    "logic",
    "The app accepts data that is the right shape but makes no sense — here a negative quantity. The form/field passed the usual format checks, but nobody checked the business rule (a quantity must be positive and within stock).",
    "Attackers abuse these gaps for profit: negative quantities or prices that create refunds, orders beyond stock, or amounts that go the wrong way.",
    "Validate against the business rules on the server, not just the format: ranges, limits, stock, and relationships between fields. Reject impossible values (`qty >= 1`), recompute totals server-side, and never rely on the browser's checks.",
    [WSTG("10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation"), CHEAT("Input_Validation_Cheat_Sheet"), CWE(20)],
  ),
  "request-forgery-logic": k(
    "logic",
    "A value the page treats as fixed can actually be changed by the sender. We altered a hidden price field to a harmless 0.01 and the server accepted it, because the price is enforced only in the browser.",
    "Buyers can set their own prices, totals, discounts or roles by editing the request, causing direct financial loss or privilege gain.",
    "Never trust client-supplied amounts or roles. Recompute prices, totals and discounts on the server from trusted data (the product id and the catalogue), and derive the role from the session. Treat hidden and disabled fields as fully attacker-controlled.",
    [WSTG("10-Business_Logic_Testing/02-Test_Ability_to_Forge_Requests"), CHEAT("Input_Validation_Cheat_Sheet"), CWE(602)],
  ),
  "integrity-check-missing": k(
    "logic",
    "Important values the browser controls are used with nothing to prove they were not tampered with: a hidden price/total/role is sent with no signature, and/or third-party scripts load with no Subresource Integrity.",
    "Without integrity, a user can tamper with security-relevant values, and a compromised CDN can quietly swap a third-party script for a malicious one that runs on your page.",
    "Recompute or sign security-relevant values on the server rather than trusting the posted ones. Add `integrity` (a SHA hash) and `crossorigin` to third-party `<script>`/`<link>` tags so the browser rejects altered files, and pin versions.",
    [WSTG("10-Business_Logic_Testing/03-Test_Integrity_Checks"), MDN("Web/Security/Subresource_Integrity"), CWE(353)],
  ),
  "timing-leak": k(
    "logic",
    "How long the server takes to answer reveals a secret. A request for a valid account was consistently slower than one for an unknown account, because the server does extra work (such as hashing a password) only when the account exists. This is a heuristic from a small, bounded sample.",
    "Attackers can tell which usernames exist — and sometimes whether a password is partly correct — just by measuring response times, even when the messages look identical.",
    "Do equal work for valid and invalid inputs and use constant-time comparisons for secrets. Always run the password hash (even against a dummy hash) so a missing account is not faster, and add small jitter and rate limiting on sensitive endpoints.",
    [WSTG("10-Business_Logic_Testing/04-Test_for_Process_Timing"), CHEAT("Authentication_Cheat_Sheet"), CWE(208)],
  ),
  "rate-limit-missing": k(
    "logic",
    "A sensitive action has no brake. A small, paced burst of requests was all accepted with no throttling, no `429 Too Many Requests`, and no slow-down (we never flooded the server).",
    "Without a limit, attackers can guess passwords, scrape data, send bulk messages, or exhaust a limited resource at high speed.",
    "Add rate limiting per IP and per account on sensitive endpoints (login, search, reset, checkout), returning `429` with a `Retry-After` header, plus exponential backoff and CAPTCHAs on abuse. Enforce it at the gateway/server, not only in the client.",
    [WSTG("10-Business_Logic_Testing/05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits"), CHEAT("Denial_of_Service_Cheat_Sheet"), CWE(770)],
  ),
  "workflow-bypass": k(
    "logic",
    "A multi-step process can be jumped into part-way. We opened the final step (an order confirmation) directly and it reported success, even though the earlier steps (cart, payment) never ran — the order is enforced only by the UI.",
    "Users can skip required steps such as payment, verification or approval, getting the end result (a confirmed order, an unlocked feature) without completing the process.",
    "Track the workflow's state on the server and, at each step, verify the prerequisites were completed in order for this user/session. Reject a step whose earlier stages are missing, and make each stage idempotent and tamper-resistant.",
    [WSTG("10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows"), CHEAT("Input_Validation_Cheat_Sheet"), CWE(840)],
  ),
  "app-misuse-defense": k(
    "logic",
    "The app shows no reaction to obvious misuse. Repeated deliberately-odd requests were all answered normally and verbosely, with no sign of anomaly detection, throttling, or an \"unusual activity\" response. This is a light observational signal, not proof of a specific exploit.",
    "An application that never notices abnormal behaviour gives attackers unlimited, quiet attempts to probe and abuse it before anyone reacts.",
    "Detect and respond to misuse: log security-relevant events, watch for patterns (many failures, out-of-order steps, parameter tampering), and respond with throttling, step-up checks or temporary blocks. Alert on anomalies and keep error messages generic.",
    [WSTG("10-Business_Logic_Testing/07-Test_Defenses_Against_Application_Misuse"), CHEAT("Logging_Cheat_Sheet"), CWE(799)],
  ),
  "unexpected-file-type-upload": k(
    "logic",
    "The upload accepts file types it should not. A file with an unexpected type (an SVG where only raster images are expected) was accepted with no validation. The content we sent was benign and inert.",
    "Unexpected types enable abuse: an SVG can carry script (stored XSS), and other types can bypass processing assumptions or be served back to victims.",
    "Validate the extension AND the real content/MIME type against a strict allow-list of exactly what you need, cap the size, rename files, strip metadata, and serve uploads from a separate, non-executing origin with `Content-Disposition: attachment`.",
    [WSTG("10-Business_Logic_Testing/08-Test_Upload_of_Unexpected_File_Types"), CHEAT("File_Upload_Cheat_Sheet"), CWE(434)],
  ),
  "malicious-file-upload": k(
    "logic",
    "The upload accepts a file named like dangerous server code (such as `.php`) with no validation. The payload we sent was inert — a harmless marker, not a webshell — but the weak validation that let it through would let a real one through too.",
    "If executable types are accepted and stored where the server can run them, an attacker uploads a webshell and runs their own code on the server — full compromise.",
    "Enforce a strict allow-list of extensions and content types, verify the file's real content (magic bytes), store uploads outside the web root on a non-executing origin, generate new file names, and scan files. Never trust the client-supplied name or type.",
    [WSTG("10-Business_Logic_Testing/09-Test_Upload_of_Malicious_Files"), CHEAT("File_Upload_Cheat_Sheet"), CWE(434)],
  ),
  "race-condition": k(
    "logic",
    "A one-time action can be done several times at once. Firing a few identical requests in parallel at a limited action (such as redeeming a single-use coupon) let more than one succeed, because the limit is checked and then applied with a gap in between, not atomically.",
    "Attackers exploit the gap to double-spend: redeem a coupon twice, withdraw the same balance more than once, or apply a one-time discount repeatedly.",
    "Make the check-and-update atomic: a database unique constraint or conditional update (`UPDATE ... WHERE used = false`), row locking, or an idempotency key so repeated requests collapse to one. Do not rely on a read-then-write across two statements.",
    [WSTG("10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation"), CHEAT("Transaction_Authorization_Cheat_Sheet"), CWE(362)],
  ),
};
