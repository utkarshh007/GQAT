// e2e expectations for the crypto-area WSTG demo defects (demo-app/wstg/crypto.mjs). Traps (securelogin) are listed
// in crypto.md and must NOT match.
import type { Defect } from "../defects.ts";

const t = (f: { title: string; detail: string; url: string }) => `${f.title} ${f.detail} ${f.url}`;

export const cryptoDefects: Defect[] = [
  { id: 80, name: "Cleartext credential submission (/wstg/crypto/login)", match: (f) => f.kind === "cleartext-submission" && /\/wstg\/crypto\/login|acme-legacy\.test|cleartext/i.test(t(f)) },
  { id: 81, name: "Session token over cleartext channel (/wstg/crypto/transmit)", match: (f) => f.kind === "cleartext-channel" && /\/wstg\/crypto\/transmit|session_token|unencrypted/i.test(t(f)) },
  { id: 82, name: "Padding oracle (/wstg/crypto/token?c=)", match: (f) => f.kind === "padding-oracle" && /\/wstg\/crypto\/token|padding/i.test(t(f)) },
];
