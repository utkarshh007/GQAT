// e2e expectations for the client-side WSTG demo defects (demo-app/wstg/client.mjs). One matcher per planted defect,
// matching on kind plus a distinctive route/text fragment. Traps (…safe routes) are listed in client.md and must NOT
// match any matcher here.
import type { Defect } from "../defects.ts";

const t = (f: { title: string; detail: string; url: string }) => `${f.title} ${f.detail} ${f.url}`;

export const clientDefects: Defect[] = [
  { id: 100, name: "HTML injection (/wstg/client/html?msg=)", match: (f) => f.kind === "html-injection" && /\/wstg\/client\/html\b|"msg"/.test(t(f)) },
  { id: 101, name: "DOM-based XSS (/wstg/client/domxss)", match: (f) => f.kind === "dom-xss" && /\/wstg\/client\/domxss|location\.hash/.test(t(f)) },
  { id: 102, name: "Iframe injection (/wstg/client/iframe?src=)", match: (f) => f.kind === "iframe-injection" && /\/wstg\/client\/iframe\b|frame/i.test(t(f)) },
  { id: 103, name: "Client-side URL redirect (/wstg/client/credirect)", match: (f) => f.kind === "client-url-redirect" && /\/wstg\/client\/credirect|location\.assign/.test(t(f)) },
  { id: 104, name: "CSS injection (/wstg/client/css?color=)", match: (f) => f.kind === "css-injection" && /\/wstg\/client\/css\b|style context/.test(t(f)) },
  { id: 105, name: "Client resource manipulation (/wstg/client/resource?asset=)", match: (f) => f.kind === "client-resource-manipulation" && /\/wstg\/client\/resource\b|resource URL/.test(t(f)) },
  { id: 106, name: "Insecure WebSocket (/wstg/client/websocket)", match: (f) => f.kind === "websocket-insecure" && /\/wstg\/client\/websocket|ws:\/\//.test(t(f)) },
  { id: 107, name: "Insecure postMessage (/wstg/client/postmessage)", match: (f) => f.kind === "postmessage-insecure" && /\/wstg\/client\/postmessage|event\.origin/.test(t(f)) },
  { id: 108, name: "Sensitive data in web storage (/wstg/client/storage)", match: (f) => f.kind === "web-storage-sensitive" && /\/wstg\/client\/storage|email|address|name/i.test(t(f)) },
];
