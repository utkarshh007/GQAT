# SpiderNetra Bridge (Firefox)

Firefox does not let extensions use a DevTools debugger, which SpiderNetra needs to click, type, watch the network and
take screenshots. The **SpiderNetra Bridge** is a small companion program that does it instead:

1. The SpiderNetra Firefox extension starts the Bridge through Firefox native messaging when a scan starts.
2. The Bridge opens a **dedicated Firefox window** with its own temporary profile (your normal profile, cookies and
   history are never touched) and drives it over WebDriver BiDi, Firefox's automation interface.
3. The SpiderNetra engine runs in the extension exactly as in Chrome; the Bridge answers its DevTools commands in
   Firefox (`src/shim.ts`). Closing the scan window stops the scan. The window closes when the scan ends.

## Requirements

- Firefox 128 or newer (141+ recommended: response-body checks need it).
- Node.js 24 or newer.

## Install

Windows (PowerShell, no administrator rights needed):

```
powershell -ExecutionPolicy Bypass -File install.ps1
```

macOS / Linux:

```
sh install.sh
```

The installer copies the Bridge to `%LOCALAPPDATA%\SpiderNetra\bridge` (Windows) or `~/.spidernetra/bridge`, and
registers it with Firefox for the add-on `spidernetra@netras.io` only. Restart Firefox afterwards. Uninstall with
`install.ps1 -Uninstall` or `install.sh --uninstall`.

If Firefox is not in its usual place, set `SPIDERNETRA_FIREFOX` to the full path of `firefox.exe` / `firefox`.

## What differs from Chrome

| Check | In Firefox |
|---|---|
| HTTPS certificate details (expiry, issuer, TLS version) | Not available to automation; reported as not checked |
| Phone touch emulation | Only on Firefox versions that support it; otherwise screen size only |
| Response bodies (error-detail leaks, compression) | Firefox 141+ |
| PDF export of a report | **Download PDF** opens Firefox's own Save dialog (Chrome downloads it straight away); same A4 layout and footer |

Everything else (explore, forms, UI/UX at desktop/tablet/phone sizes, monkey, API replay, site audit, security
probes, evidence screenshots with the problem boxed in red, sign-in with test accounts) runs as in Chrome.

## Develop

`npm run typecheck`; `node src/main.ts` runs the Bridge directly (it speaks native messaging on stdin/stdout).
