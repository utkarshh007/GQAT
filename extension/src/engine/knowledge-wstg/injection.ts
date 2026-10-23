// WSTG knowledge entries for the injection area (OWASP WSTG 07 — Input Validation / Injection). One entry per finding
// kind this area emits, keyed by the exact kind string. Plain-English for a non-technical reader; concrete fixes.
import type { Knowledge } from "../knowledge.ts";
import { k, CWE, WSTG, CHEAT, TOP10 } from "./kb.ts";

export const injectionKnowledge: Record<string, Knowledge> = {
  "sql-injection": k(
    "injection",
    "Text typed into the site (here a web-address parameter) is pasted straight into a database query. By sending `' OR '1'='1` versus `' AND '1'='2` we got two clearly different answers, which proves the input changes the query — like whispering extra instructions a clerk reads out as if they were orders.",
    "An attacker can read, change or delete anything in the database: customer records, passwords, orders. It is one of the most damaging and common web weaknesses.",
    "Never build SQL by joining strings with user input. Use parameterised queries (bind variables) or a trusted ORM, e.g. `db.query('SELECT * FROM products WHERE id = ?', [id])`. Validate that numeric fields are numbers, and give the database account only the rights it needs.",
    [WSTG("07-Input_Validation_Testing/05-Testing_for_SQL_Injection"), CHEAT("SQL_Injection_Prevention_Cheat_Sheet"), CWE(89)],
  ),
  "nosql-injection": k(
    "injection",
    "The site uses a NoSQL database (such as MongoDB) and lets user input become a query operator instead of a plain value. Sending an operator like `[$ne]` (\"not equal\") changed the result — the input was treated as a command, not data.",
    "Attackers can bypass logins, read other people's records or pull back far more data than intended, without ever knowing a password.",
    "Treat every value as a plain value, never an object. Reject or coerce inputs so a field like `password` can only be a string, e.g. `if (typeof password !== 'string') reject()`. Use a schema validator (zod, Joi, Mongoose schemas) and avoid passing raw request bodies into query filters.",
    [WSTG("07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection"), CHEAT("Injection_Prevention_Cheat_Sheet"), CWE(943)],
  ),
  "command-injection": k(
    "injection",
    "Input reaches a system command the server runs. We added a harmless separator that made the server pause for a measurable moment (a timing signal), which shows our text was executed by the operating system rather than treated as data.",
    "An attacker could run commands on the server — read files, install software, or take the machine over completely. This is among the most serious weaknesses.",
    "Do not pass user input to a shell. Call programs directly with an argument array and no shell, e.g. `execFile('ping', ['-c', '1', host])` rather than `exec('ping ' + host)`. Allow-list exactly what is permitted (for a hostname, only letters, digits, dots and hyphens) and reject everything else.",
    [WSTG("07-Input_Validation_Testing/12-Testing_for_Command_Injection"), CHEAT("OS_Command_Injection_Defense_Cheat_Sheet"), CWE(78)],
  ),
  "file-inclusion": k(
    "injection",
    "A parameter names a file the server opens, and it accepts `../../` path tricks to step outside the intended folder. We asked for a well-known system file and the server returned its recognisable contents, proving the path is attacker-controlled (we did not keep the file).",
    "Attackers can read configuration, source code or password files, and on some setups run their own code, leading to full compromise.",
    "Never build file paths from user input. Map a fixed set of allowed names to known files (`{ invoice: '/docs/invoice.pdf' }`), or strip directory parts and confirm the resolved path stays inside the intended folder (`path.resolve(base, name).startsWith(base)`). Turn off remote file includes.",
    [WSTG("07-Input_Validation_Testing/11.1-Testing_for_Local_File_Inclusion"), CHEAT("File_Upload_Cheat_Sheet"), CWE(98)],
  ),
  "ssrf": k(
    "injection",
    "A parameter tells the server which web address to fetch, and it will fetch whatever we give it. We pointed it at a harmless marker page inside the allowed site and saw the server fetch it — proof the server makes requests on our behalf (Server-Side Request Forgery).",
    "Attackers can make the server reach internal systems and cloud metadata that are normally unreachable from outside, stealing credentials or scanning the internal network.",
    "Do not fetch arbitrary user-supplied URLs. Allow-list the exact hosts you need, reject addresses that resolve to internal/private ranges, disable redirects, and require `https`. Put outbound calls behind a locked-down proxy rather than letting the app connect anywhere.",
    [WSTG("07-Input_Validation_Testing/19-Testing_for_Server-Side_Request_Forgery"), CHEAT("Server_Side_Request_Forgery_Prevention_Cheat_Sheet"), CWE(918)],
  ),
  "xxe": k(
    "injection",
    "The server accepts XML and expands \"entities\" (shortcuts defined inside the document). We sent a harmless internal entity and it was expanded in the reply, which shows the XML parser follows instructions embedded in the data (XML External Entity, XXE).",
    "With a real external entity an attacker could read server files, make the server perform requests, or exhaust its memory, depending on configuration.",
    "Turn off DTDs and external entities in the XML parser. For example in Java `factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true)`; in libxml2-based parsers do not enable `NOENT`. Prefer JSON when you do not need XML.",
    [WSTG("07-Input_Validation_Testing/07-Testing_for_XML_Injection"), CHEAT("XML_External_Entity_Prevention_Cheat_Sheet"), CWE(611)],
  ),
  "xml-injection": k(
    "injection",
    "User input is placed into an XML document without escaping, so added tags or special characters change the document's structure rather than appearing as plain text.",
    "Attackers can alter the meaning of the XML — add or change fields, bypass checks, or set up follow-on attacks such as XXE — depending on how the document is used.",
    "Escape user input before putting it into XML (`<` becomes `&lt;`, `&` becomes `&amp;`) or build the document with a library that does this for you. Validate incoming XML against a strict schema (XSD) and reject anything that does not match.",
    [WSTG("07-Input_Validation_Testing/07-Testing_for_XML_Injection"), CHEAT("Injection_Prevention_Cheat_Sheet"), CWE(91)],
  ),
  "ldap-injection": k(
    "injection",
    "A login or search box feeds a directory (LDAP) query. Special characters such as `*` and `)(` changed the query or produced a directory error, showing the input is not properly separated from the query.",
    "Attackers can bypass a login, list accounts or read directory information they should not see.",
    "Escape LDAP special characters (`* ( ) \\ /` and the null byte) before putting input into a filter, or use parameterised directory APIs. Validate inputs against an allow-list and show a generic error instead of the raw directory message.",
    [WSTG("07-Input_Validation_Testing/06-Testing_for_LDAP_Injection"), CHEAT("LDAP_Injection_Prevention_Cheat_Sheet"), CWE(90)],
  ),
  "orm-injection": k(
    "injection",
    "The site uses an ORM (a library that writes database queries for you), but user input still reaches the raw query underneath. A quote or brace produced an ORM-specific database error (for example from Sequelize, Hibernate or Django), a sign the query is built from input.",
    "This is SQL injection wearing a seatbelt that is unbuckled: attackers may still read or change database data through the ORM.",
    "Use the ORM's safe query builders and bound parameters, never string concatenation or raw-query helpers with user input (avoid `sequelize.query('... ' + v)`; pass `{ replacements }` instead). Validate input types and show a generic error page.",
    [WSTG("07-Input_Validation_Testing/05-Testing_for_SQL_Injection"), CHEAT("SQL_Injection_Prevention_Cheat_Sheet"), CWE(89)],
  ),
  "ssi-injection": k(
    "injection",
    "The server supports Server-Side Includes (small directives inside pages, like `<!--#echo ... -->`) and evaluated a directive we put in an input, instead of showing it as text. Our harmless marker directive was replaced by its computed value.",
    "An attacker could make the server reveal information or, on some setups, run commands, by embedding directives in input that gets stored or reflected.",
    "Turn off Server-Side Includes unless you truly need them (Apache `Options -Includes`). Escape user input so directive characters (`<!--#`) cannot take effect, and never store user input into pages that the server parses for includes.",
    [WSTG("07-Input_Validation_Testing/08-Testing_for_SSI_Injection"), CHEAT("Injection_Prevention_Cheat_Sheet"), CWE(97)],
  ),
  "xpath-injection": k(
    "injection",
    "A search or login field feeds an XPath query (a way of picking items out of XML). Query characters such as `' or '1'='1` changed the result or caused an XPath error, showing input is mixed into the query.",
    "Attackers can bypass authentication or read parts of the XML data store they should not be able to reach.",
    "Use parameterised XPath (variable binding) rather than building the query by joining strings, and escape quotes in any value you must inline. Validate inputs against an allow-list and return a generic error.",
    [WSTG("07-Input_Validation_Testing/09-Testing_for_XPath_Injection"), CHEAT("Injection_Prevention_Cheat_Sheet"), CWE(643)],
  ),
  "http-response-splitting": k(
    "injection",
    "A parameter is copied into a response header (such as a redirect location or a cookie). We sent an encoded line break (CRLF) and a new header line appeared, which means the input can break out of its header and add its own.",
    "Attackers can inject extra headers or even a second response, enabling cache poisoning, cookie fixing or reflected attacks against other visitors.",
    "Never put raw user input into response headers. Strip or reject carriage-return and line-feed characters (`\\r`, `\\n`) and use your framework's header API, which rejects line breaks. For redirects, map input to a fixed allow-list of destinations.",
    [WSTG("07-Input_Validation_Testing/15-Testing_for_HTTP_Splitting_Smuggling"), CHEAT("Unvalidated_Redirects_and_Forwards_Cheat_Sheet"), CWE(113)],
  ),
  "http-smuggling": k(
    "injection",
    "When a front-end server and a back-end server disagree about where one request ends and the next begins, an attacker can smuggle a hidden request through (HTTP request smuggling). This is a heuristic warning: we saw ambiguous length/encoding signals in the responses, not a confirmed exploit.",
    "If confirmed, attackers can poison caches, bypass security controls and hijack other users' requests. Confirming it safely needs a raw-socket tool; a browser cannot send the malformed requests involved.",
    "Make the front-end and back-end agree on request parsing: reject requests that contain both `Content-Length` and `Transfer-Encoding`, use HTTP/2 end to end where possible, and keep proxies and servers patched. Verify with a dedicated tool such as a request-smuggling scanner.",
    [WSTG("07-Input_Validation_Testing/15-Testing_for_HTTP_Splitting_Smuggling"), TOP10("A05_2021-Security_Misconfiguration/"), CWE(444)],
  ),
  "parameter-pollution": k(
    "injection",
    "The same parameter was sent twice with different values, and the site handled the two copies inconsistently — one part of the app used the first value, another used the second (HTTP Parameter Pollution).",
    "Inconsistent handling can be used to slip past input filters, confuse access checks, or trigger errors, especially when a request passes through several components.",
    "Decide on one rule for duplicate parameters and apply it everywhere (for example, always take the first, or reject duplicates). Use a single, well-tested parser for query and form data, and validate the final value after parsing.",
    [WSTG("07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution"), CHEAT("Input_Validation_Cheat_Sheet"), CWE(235)],
  ),
  "host-header-injection": k(
    "injection",
    "The site appears to trust the `Host` header (which says what address the visitor asked for) and reflect it into links or redirects. A browser cannot rewrite this header, so this is a detection-only heuristic and should be confirmed with a command-line tool.",
    "If confirmed, an attacker can poison password-reset links and caches by making the server generate links that point at a site they control.",
    "Do not build absolute URLs from the incoming `Host` header. Configure a fixed, expected host name (or a small allow-list) on the server, and validate the `Host` header against it, returning an error when it does not match. Confirm with `curl -H 'Host: evil.example' https://yoursite`.",
    [WSTG("07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection"), CHEAT("Unvalidated_Redirects_and_Forwards_Cheat_Sheet"), CWE(644)],
  ),
};
