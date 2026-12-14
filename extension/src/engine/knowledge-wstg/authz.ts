// WSTG knowledge entries for the authorization area (OWASP WSTG 05). One entry per finding kind this area emits,
// keyed by the exact kind string. Plain-English for a non-technical reader; concrete fixes.
import type { Knowledge } from "../knowledge.ts";
import { k, CWE, WSTG, CHEAT, TOP10 } from "./kb.ts";

export const authzKnowledge: Record<string, Knowledge> = {
  idor: k(
    "authz",
    "An id in the address points straight at a record, and the app does not check it is yours. Signed in as a low-privileged test account, we changed an id from one we own to a neighbouring one and got back another user's object. We confirmed only that it belonged to someone else — we did not read the data.",
    "Attackers can read or change other people's records — orders, invoices, messages, profiles — just by changing a number in the URL (Insecure Direct Object Reference).",
    "Check ownership on the server for every object access: confirm the current user is allowed this exact record (`where id = ? AND owner_id = session.user`), not just that the id exists. Prefer unguessable identifiers (UUIDs) and deny by default.",
    [WSTG("05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References"), CHEAT("Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet"), CWE(639)],
  ),
  "privilege-escalation": k(
    "authz",
    "A normal user can reach an administrator area. Signed in as a non-admin test account, we opened an admin page directly and it loaded, because the admin section is only hidden in the menu, not actually protected on the server.",
    "Any logged-in user can perform administrator actions — manage users, change prices, read everything — by simply browsing to the admin pages (vertical privilege escalation).",
    "Enforce the user's role on the server for every privileged page and action, from the authenticated session (never from a parameter or the UI). Use a central role check that denies by default, and cover both pages and the APIs behind them.",
    [WSTG("05-Authorization_Testing/03-Testing_for_Privilege_Escalation"), CHEAT("Authorization_Cheat_Sheet"), CWE(269)],
  ),
  "authz-bypass": k(
    "authz",
    "The app lets the request decide what the caller is allowed to do. Adding something like `role=admin` to the request returned admin-only content, because the server trusts an access decision supplied by the client instead of working it out from the session.",
    "Anyone can grant themselves extra access by editing a parameter, header or hidden field, reaching data and actions meant for other roles.",
    "Make all authorization decisions on the server from the authenticated session, never from client-supplied values. Ignore role/permission fields in the request, apply a deny-by-default central policy, and check it on every endpoint including the APIs.",
    [WSTG("05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema"), CHEAT("Authorization_Cheat_Sheet"), TOP10("A01_2021-Broken_Access_Control/")],
  ),
  "directory-traversal": k(
    "authz",
    "A download/view parameter names a file the server opens, and it accepts `../` steps to climb out of the intended folder. We asked for a well-known system file and the server returned its recognisable contents (matched phrase only, we did not keep the file).",
    "Attackers can read files outside the intended folder — configuration, source code, credentials — and on some setups reach files they should never be able to download.",
    "Do not build file paths from user input. Map a fixed set of allowed names to known files, or strip directory parts and confirm the resolved path stays inside the intended folder (`path.resolve(base, name).startsWith(base)`). Enforce access control on the file too.",
    [WSTG("05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include"), CHEAT("File_Upload_Cheat_Sheet"), CWE(22)],
  ),
  "oauth-misconfig": k(
    "authz",
    "The OAuth/OIDC sign-in link is configured weakly in ways visible in the browser — for example no `state` value (so the callback is not protected against forgery), a wildcard `redirect_uri`, the implicit flow that puts the token in the URL, or an over-broad scope.",
    "These let an attacker forge the sign-in callback, redirect tokens to a site they control, or steal a token from the URL, taking over the linked account.",
    "Always send and verify a random `state` (and PKCE for public clients). Allow only exact, pre-registered `redirect_uri` values (no wildcards). Use the authorization-code flow, not implicit. And request the narrowest scopes needed. Validate `state` and the token audience on return.",
    [WSTG("05-Authorization_Testing/05-Testing_for_OAuth_Weaknesses"), CHEAT("OAuth2_Cheat_Sheet"), CWE(346)],
  ),
};
