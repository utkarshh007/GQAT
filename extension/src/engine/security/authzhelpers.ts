// Pure, unit-tested helpers for the authorization WSTG tests (OWASP WSTG 05). They recognise a path-traversal file
// signature (the file is never stored — only the signature match is used), and list the visible weaknesses of an
// OAuth/OIDC authorize URL. Nothing here reads or stores real object data; the tests confirm unauthorized ACCESS
// (a marker belonging to another object), never the content. See ARCHITECTURE.md "v1.2: WSTG deep-security tests".

/** A Unix password-file signature for an authz traversal (matched phrase only; the file is never stored). */
export function matchesPasswdSig(body: string): boolean {
  return /root:.*:0:0:/.test(body || "") || /:\/(bin|usr\/sbin)\/(ba|no)?(sh|login)\b/.test(body || "");
}

/** A hidden "ownership" marker showing a response belongs to a DIFFERENT object/user than the current account. The
 * marker is a benign label the demo plants (e.g. "owner=other"); no real data is read. */
export function belongsToOther(body: string, ownMarker: string, otherMarker: string): boolean {
  const b = body || "";
  return b.includes(otherMarker) && !b.includes(ownMarker);
}

/** Parse an OAuth/OIDC authorize URL and list the weaknesses visible in the browser (CSRF state, redirect_uri,
 * implicit flow, over-broad scope). Observational only. */
export function oauthWeaknesses(authUrl: string): string[] {
  let u: URL;
  try {
    u = new URL(authUrl);
  } catch {
    return [];
  }
  const q = u.searchParams;
  const out: string[] = [];
  const state = q.get("state");
  if (state == null || state === "") out.push("there is no `state` parameter, so the callback is not protected against CSRF");
  else if (state.length < 8 || /^(0|1|test|state|xyz|abc|none)$/i.test(state)) out.push("the `state` value is short or guessable, weakening the CSRF protection");
  const rt = (q.get("response_type") || "").toLowerCase();
  if (/\btoken\b/.test(rt)) out.push("it uses the implicit flow (`response_type=token`), returning the access token in the URL fragment where scripts and history can read it");
  const ru = q.get("redirect_uri") || "";
  if (ru === "*" || ru.includes("*")) out.push("the `redirect_uri` accepts a wildcard, so tokens can be redirected to any site");
  const scope = q.get("scope") || "";
  if (/(^|[\s,])(\*|all|admin|full_access|read_write_all|offline_all)([\s,]|$)/i.test(scope)) out.push(`it requests an overly broad scope (\`${scope.slice(0, 40)}\`)`);
  return out;
}
