// Who may send the background worker commands. Pure, unit tested.

/**
 * Only SpiderNetra's own pages (the side panel) may control runs: not web pages, not other extensions. `baseUrl` is the
 * extension's own address (chrome.runtime.getURL("")): chrome-extension://<id>/ in Chromium browsers,
 * moz-extension://<per-install UUID>/ in Firefox, where the id is the add-on id and not part of the address.
 */
export function trustedSender(sender: { id?: string; url?: string }, extensionId: string, baseUrl = `chrome-extension://${extensionId}/`): boolean {
  return sender.id === extensionId && typeof sender.url === "string" && sender.url.startsWith(baseUrl);
}
