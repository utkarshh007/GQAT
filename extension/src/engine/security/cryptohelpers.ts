// Pure, unit-tested helpers for the crypto-area WSTG tests: recognising weak TLS protocols, spotting CBC-looking
// encrypted blobs and tampering one byte for a (detection-only) padding-oracle probe, and recognising sensitive form
// fields. No real cryptography is performed; we never decrypt anything.

/** A TLS protocol string older than TLS 1.2 (or SSL), returned as a reason, else null. Browser sees protocol only. */
export function weakProtocol(proto: string | undefined): string | null {
  const p = (proto ?? "").trim();
  if (!p) return null;
  if (/SSL\s*v?[23]?/i.test(p) && !/TLS/i.test(p)) return `the connection used ${p}, an obsolete SSL protocol`;
  const m = /TLS\s*1\.(\d)/i.exec(p);
  if (m && Number(m[1]) < 2) return `the connection used ${p}, older than TLS 1.2`;
  return null;
}

/** A base64 value that looks like a CBC-mode ciphertext: base64 charset, decodes to a multiple of 16 bytes, >= 2 blocks. */
export function looksLikeCbcBlob(value: string): boolean {
  const v = value.trim();
  if (v.length < 24 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(v)) return false;
  const bytes = base64Len(v);
  return bytes > 0 && bytes % 16 === 0 && bytes >= 32;
}

/** The number of bytes a base64 (or base64url) string decodes to, without decoding its contents. */
export function base64Len(v: string): number {
  const clean = v.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  // Every 4 base64 characters carry 3 bytes; a remainder of 2 chars carries 1 byte and 3 chars carry 2 bytes.
  const rem = clean.length % 4;
  const extra = rem === 2 ? 1 : rem === 3 ? 2 : 0;
  return Math.floor(clean.length / 4) * 3 + extra;
}

/** Flips one byte of a base64 blob by changing its last data character, so the final CBC block differs. Safe: this
 * does not decrypt anything, it only changes the value we send so the server's response can be compared. */
export function tamperBase64(v: string): string {
  const m = /^([A-Za-z0-9+/_-]*?)([A-Za-z0-9+/_-])(={0,2})$/.exec(v.trim());
  if (!m) return v;
  const last = m[2]!;
  const alt = last === "A" ? "B" : "A";
  return m[1]! + alt + m[3]!;
}

const PADDING_PHRASE = /(padding (is )?(invalid|incorrect|error)|bad padding|BadPaddingException|PKCS7|decrypt(ion)? (failed|error)|invalid (block|ciphertext)|MAC (check )?failed|cipher: message authentication failed)/i;
export function paddingPhrase(body: string): string | null {
  const m = PADDING_PHRASE.exec(body.slice(0, 8000));
  return m ? m[0].slice(0, 80) : null;
}

/** A padding oracle is suspected when a one-byte change turns a valid (2xx) response into a distinguishable error. */
export function paddingOracleConfirms(
  valid: { status: number; size: number; body: string },
  tampered: { status: number; size: number; body: string },
): boolean {
  if (!valid.status || !tampered.status) return false;
  if (valid.status >= 400) return false; // the original must be accepted
  // A distinguishable difference: a different status, a padding-specific phrase, or a clearly different body size.
  if (tampered.status !== valid.status && tampered.status >= 400) return true;
  if (paddingPhrase(tampered.body) && !paddingPhrase(valid.body)) return true;
  return false;
}

/** Field names that mean a form carries credentials or other sensitive data (so submission must be encrypted). */
const SENSITIVE_FIELD = /pass(word)?|passwd|pwd|credit|card(num(ber)?)?|cardno|cvv|cvc|ssn|iban|account(num(ber)?)?|secret|token|otp|pin/i;
export function sensitiveFieldIn(names: string[]): string | null {
  return names.find((n) => SENSITIVE_FIELD.test(n)) ?? null;
}
