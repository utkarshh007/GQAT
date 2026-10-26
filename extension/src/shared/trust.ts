// Who may send the background worker commands. Pure, unit tested.

/** Only SpiderNetra's own pages (the side panel) may control runs: not web pages, not other extensions. */
export function trustedSender(sender: { id?: string; url?: string }, extensionId: string): boolean {
  return sender.id === extensionId && typeof sender.url === "string" && sender.url.startsWith(`chrome-extension://${extensionId}/`);
}
