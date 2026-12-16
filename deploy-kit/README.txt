GQAT Deployment Kit — https://gqat.trever.si
======================================================

What is in this kit:
  GQAT-Deployment-Guide.pdf   The full guide, step by step (start with Section 0)
  GQAT-User-Guide.pdf         One page to send to end users
  env.production.template            Server settings file (gqat.trever.si already filled in)
  server-commands.txt                Every server command, in order, ready to copy
  extension-packages/
    gqat-spider-1.0.0.zip          Store-ready build for Chrome Web Store, Edge Add-ons, Opera
    gqat-spider-firefox-1.0.2.zip  Store-ready build for Firefox Add-ons (AMO)
  source/gqat-spider/              The complete source code, including the latest changes

Start here:
  1. Open GQAT-Deployment-Guide.pdf and read Section 0: who does what.
  2. Server owner: follow Sections 3 and 4. Copy commands from server-commands.txt.
     Get the code with git clone, or upload source/gqat-spider if you have no GitHub access.
  3. Settings file: env.production.template. ACME_EMAIL and SETTINGS_KEY must be added on the server.
  4. Publisher: upload the zips in extension-packages/ (guide Section 7).
  5. To send to end users: GQAT-User-Guide.pdf.

Two things before launch (guide Section 8):
  - On the live server only 5 new sign-ups per hour get through, for everyone together. Needs a code fix.
  - Signing in alone does not turn on Claude AI; a licence key or Anthropic key is needed. Needs a code fix.
  Once fixed, rebuild the extension packages (guide Section 7, Step 1) before uploading.

Not in this kit, on purpose: passwords, keys, the root password, the database, node_modules.
Share secrets through a password manager — never add them to this kit.
