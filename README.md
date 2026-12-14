# GQAT

An AI QA tester for any web application. Open your app, click the GQAT goat in the toolbar, choose what to test,
and watch it work in a side panel: it visits every reachable page, fills forms with good and bad data, checks
the layout at three screen sizes, runs seeded chaos, replays your app's own API calls with bad input, and
checks for common security weaknesses. Every finding comes with steps to reproduce and a screenshot, and every
run produces a report you can download as HTML or JSON.

It tests only the sites you name, and only to the depth you allow.

```
┌─────────────────────┐        ┌──────────────────────┐        ┌───────────────┐
│  Browser extension  │──────▶ │   GQAT server        │──────▶ │  Claude API   │
│  runs the tests     │ ◀──────│  decides, judges,    │ ◀──────│               │
│  in your browser    │        │  writes the report   │        └───────────────┘
└─────────────────────┘        └──────────────────────┘
      your machine                   your server
```

The extension does the work in your browser. The server is the brain: it holds the AI key, signs in each user with
their GQAT account, meters usage, and runs the operations portal. **Both are needed** — the extension alone has nothing to
think with (though a rule-based fallback keeps it working when the service is unreachable).

## What's in here

| Folder | What it is |
|---|---|
| [`extension/`](extension/) | The browser extension — Chrome, Edge, Brave, Opera, Vivaldi, and Firefox. TypeScript, no framework, built with esbuild |
| [`server/`](server/) | The GQAT server: the AI brain, accounts, usage metering, and the operations portal. Node 24, `node:http`, `node:sqlite`, no build step |
| [`bridge/`](bridge/) | A companion program for Firefox, which does not let extensions use a debugger. Drives a dedicated Firefox window over WebDriver BiDi |
| [`demo-app/`](demo-app/) | A deliberately buggy shop for proving the tester finds real defects. Its known faults are listed in [DEFECTS.md](demo-app/DEFECTS.md) |
| [`deploy/`](deploy/) | Dockerfile, compose file and a Caddyfile that fetches an HTTPS certificate for you |
| [`docs/`](docs/) | Screenshots and end-to-end run artifacts |

[ARCHITECTURE.md](ARCHITECTURE.md) is the contract between the extension and the service: message shapes, test
modes, safety rules and finding types. Read it before changing either side.
[DEPLOYMENT.md](DEPLOYMENT.md) is how to put it in production.

## Try it in five minutes

You need **Node 24 or later** and a Chromium browser (version 116+).

```sh
# 1. The server
cd server
npm install
npm start                                 # http://127.0.0.1:8787

# 2. The extension, in another terminal
cd extension
npm install
npm run build                             # writes dist/
```

Open `chrome://extensions`, switch on **Developer mode**, click **Load unpacked** and choose `extension/dist`.
Pin GQAT to the toolbar.

```sh
# 3. Something to test, in a third terminal
cd demo-app
npm start                                 # http://127.0.0.1:3000
```

Open the demo shop, click the GQAT icon, create a free account (or sign in), and press **Start testing**. Signed-in
scans use the server's AI. There are no licence keys: the account is the credential.

Without an `ANTHROPIC_API_KEY` the server answers with a deterministic rule-based brain, so all of this works
offline — the findings are simply less insightful.

## What it tests

| Mode | What it does |
|---|---|
| **Explore** | Visits every reachable page in scope and presses every safe control. Records crashes, console errors, failed requests, error screens, dead links, controls that do nothing, slow pages |
| **Functional** | Finds forms and flows; fills them with valid data, then invalid — empty, too long, wrong type, boundary values |
| **UI/UX** | Each page at desktop, tablet and phone size: overflow, overlapping or clipped text, tiny tap targets, contrast |
| **Monkey** | Seeded chaos: random clicks, very long text, markup, emoji, right-to-left text, absurd numbers |
| **API** | Records the app's own fetch/XHR calls, then replays each endpoint with bad input |
| **Security** | WSTG-aligned checks: reflected markup, open redirects, exposed files, CORS, clickjacking, SQL error disclosure, authentication weaknesses. Stops at proof a weakness exists |

## Safety

This is a testing tool pointed at live applications, so the limits are not optional:

- **Scope.** The engine only visits and replays requests for the origins you name. Links elsewhere are recorded,
  never followed.
- **Safety levels.** `safe` (the default) sends nothing destructive. `standard` and `full` unlock more, and you
  choose them deliberately.
- **Never destructive.** It does not flood a site, guess passwords, or exploit what it finds. Security probes are
  paced at four requests a second and stop at proof.
- **Only test what you own or are authorised to test.** The tool will not enforce that for you.

## The operations portal

The service also serves an operations portal at `/portal` for running GQAT as a product: organizations and
members with role-based permissions, plans and subscriptions, self-serve sign-up and payment, usage quotas,
assessment history, outgoing email (SMTP), and an append-only audit trail. See [server/PORTAL.md](server/PORTAL.md).

## Development

```sh
cd server      && npm test && npm run typecheck     # 158 tests, offline
cd extension   && npm test && npm run typecheck     # 166 tests, offline
cd extension   && npm run e2e                       # drives the demo app end to end
```

Both suites run without network access or an API key. Changes to either side of the extension/service contract
belong in [ARCHITECTURE.md](ARCHITECTURE.md) in the same commit.

## Packaging for the stores

```sh
cd extension
SERVICE_URL=https://api.yourdomain.com npm run release       # Chromium zip
SERVICE_URL=https://api.yourdomain.com npm run zip:firefox   # Firefox zip
```

`SERVICE_URL` is the public address of your deployed service, and it is baked into the build — without it the
extension looks for the service on the user's own machine. `npm run release` refuses localhost, private
addresses and plain `http`, then checks the address really landed in the built code.

[DEPLOYMENT.md](DEPLOYMENT.md) is the full path from an empty server to users running scans: the service behind
HTTPS, both store uploads, the Firefox Bridge, backups and upgrades, and the traps worth knowing before you
launch. In short you need a domain, a small always-on host, and the environment variables listed in
[server/README.md](server/README.md); the files in [`deploy/`](deploy/) handle the container and the certificate.

## Licence

Private. © GQAT.
