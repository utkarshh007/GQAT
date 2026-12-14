// WSTG knowledge entries for the crypto / transport area (OWASP WSTG 09 — Testing for Weak Cryptography). One entry
// per finding kind this area emits, keyed by the exact kind string. Plain-English for a non-technical reader.
import type { Knowledge } from "../knowledge.ts";
import { k, CWE, WSTG, CHEAT, MDN } from "./kb.ts";

export const cryptoKnowledge: Record<string, Knowledge> = {
  "weak-cipher": k(
    "crypto",
    "The secure (HTTPS) connection was negotiated with an outdated protocol version (older than TLS 1.2). A browser can only see the protocol, not the full cipher list, so this is a protocol-strength check. Confirming the exact weak ciphers needs a dedicated TLS scanner.",
    "Old protocols and ciphers can be weakened or broken by attackers on the network, exposing passwords and session cookies, and they fail modern compliance standards such as PCI DSS.",
    "Allow only TLS 1.2 and TLS 1.3 with modern cipher suites, and disable SSLv3, TLS 1.0 and TLS 1.1. nginx: `ssl_protocols TLSv1.2 TLSv1.3;`. Use the Mozilla SSL Configuration Generator, and scan with a tool such as `testssl.sh` to check the cipher list.",
    [WSTG("09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security"), CHEAT("Transport_Layer_Security_Cheat_Sheet"), CWE(326)],
  ),
  "padding-oracle": k(
    "crypto",
    "A value that travels between browser and server (a cookie or parameter) looks like encrypted data using CBC mode, and when we changed one byte the server answered differently depending on whether the padding was valid. That difference is a \"padding oracle\". This is a conservative, detection-only heuristic.",
    "If confirmed, the differing responses let an attacker decrypt the data, or even forge valid encrypted values, without ever knowing the key.",
    "Do not reveal why decryption failed — return the same generic error for any bad input. Use authenticated encryption (AES-GCM, or encrypt-then-MAC) so tampered data is rejected before it is decrypted, and verify the MAC in constant time. Avoid plain CBC without an integrity check.",
    [WSTG("09-Testing_for_Weak_Cryptography/02-Testing_for_Padding_Oracle"), CHEAT("Cryptographic_Storage_Cheat_Sheet"), CWE(209)],
  ),
  "cleartext-submission": k(
    "crypto",
    "A form that collects sensitive data (a password, card number or token) sends it over an unencrypted HTTP connection rather than HTTPS. It is like posting a password on a postcard instead of in a sealed envelope.",
    "Anyone sharing the network — on public Wi-Fi, or anywhere along the path — can read the credentials or payment details as they are submitted, and take over the account.",
    "Serve the page over HTTPS and point the form's `action` at an `https://` address (or a relative path such as `action=\"/login\"`). Redirect all HTTP to HTTPS and add `Strict-Transport-Security` so browsers never try the insecure version.",
    [WSTG("09-Testing_for_Weak_Cryptography/04-Testing_for_Weak_Encryption"), CHEAT("Transport_Layer_Security_Cheat_Sheet"), CWE(319)],
  ),
  "cleartext-channel": k(
    "crypto",
    "Sensitive information — a session identifier, token or personal data — is carried over an unencrypted channel (plain HTTP) during the run, rather than over HTTPS.",
    "Attackers on the same network can read the data in transit, or steal a session identifier and impersonate the user, because nothing is encrypted.",
    "Send everything over HTTPS. Mark session and auth cookies `Secure` so they are never sent over HTTP, redirect all HTTP requests to HTTPS, and add `Strict-Transport-Security: max-age=31536000; includeSubDomains` so browsers upgrade automatically.",
    [WSTG("09-Testing_for_Weak_Cryptography/03-Testing_for_Sensitive_Information_Sent_via_Unencrypted_Channels"), MDN("Web/Security/Transport_Layer_Security"), CWE(319)],
  ),
};
