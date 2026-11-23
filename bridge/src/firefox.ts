// Starts a dedicated Firefox for a scan: its own temporary profile (the tester's profile, cookies and history are never
// touched), WebDriver BiDi on a free local port, and a clean first-run state. The profile is deleted when the scan ends.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Where Firefox usually is; SPIDERNETRA_FIREFOX overrides (any Firefox 128 or newer, including Developer Edition). */
export function findFirefox(): string | null {
  const env = process.env.SPIDERNETRA_FIREFOX;
  if (env && existsSync(env)) return env;
  const candidates =
    process.platform === "win32"
      ? [
          join(process.env.ProgramFiles ?? "C:\\Program Files", "Mozilla Firefox", "firefox.exe"),
          join(process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)", "Mozilla Firefox", "firefox.exe"),
          join(process.env.LOCALAPPDATA ?? "", "Mozilla Firefox", "firefox.exe"),
          join(process.env.ProgramFiles ?? "C:\\Program Files", "Firefox Developer Edition", "firefox.exe"),
          // Firefox from the Microsoft Store: its app execution alias, then the App Paths registration.
          join(process.env.LOCALAPPDATA ?? "", "Microsoft", "WindowsApps", "firefox.exe"),
          ...appPaths(),
        ]
      : process.platform === "darwin"
        ? ["/Applications/Firefox.app/Contents/MacOS/firefox", "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox"]
        : ["/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox", "/usr/lib/firefox/firefox"];
  return candidates.find((p) => p && existsSync(p)) ?? null;
}

/** Windows "App Paths" registrations of firefox.exe (any installer, including the Microsoft Store). */
function appPaths(): string[] {
  const out: string[] = [];
  for (const hive of ["HKCU", "HKLM"]) {
    try {
      const r = spawnSync("reg", ["query", `${hive}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\firefox.exe`, "/ve"], { encoding: "utf8", windowsHide: true });
      const m = /REG_SZ\s+(.+\.exe)/i.exec(r.stdout ?? "");
      if (m) out.push(m[1]!.trim().replace(/^"|"$/g, ""));
    } catch {
      /* no registry tool */
    }
  }
  return out;
}

// No first-run pages, update checks, telemetry or default-browser prompts in the scan window.
const PREFS: Record<string, unknown> = {
  "browser.shell.checkDefaultBrowser": false,
  "browser.startup.homepage_override.mstone": "ignore",
  "browser.startup.page": 0,
  "browser.aboutwelcome.enabled": false,
  "startup.homepage_welcome_url": "about:blank",
  "datareporting.policy.dataSubmissionEnabled": false,
  "datareporting.healthreport.uploadEnabled": false,
  "toolkit.telemetry.enabled": false,
  "app.update.enabled": false,
  "app.update.auto": false,
  "browser.tabs.warnOnClose": false,
  "browser.sessionstore.resume_from_crash": false,
  "dom.disable_open_during_load": false,
  "signon.rememberSignons": false,
  "extensions.autoDisableScopes": 15,
};

export type RunningFirefox = { wsUrl: string; stop(): void; exited: Promise<void> };

export async function launchFirefox(binary: string): Promise<RunningFirefox> {
  const profile = mkdtempSync(join(tmpdir(), "spidernetra-firefox-"));
  writeFileSync(join(profile, "user.js"), Object.entries(PREFS).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join("\n"));
  const child: ChildProcess = spawn(binary, ["--remote-debugging-port", "0", "--profile", profile, "--no-remote", "--new-instance", "about:blank"], { stdio: ["ignore", "ignore", "pipe"], windowsHide: false });
  const cleanup = () => {
    try {
      // Windows: Firefox can hold profile files for a moment after it exits, so retry for a few seconds.
      rmSync(profile, { recursive: true, force: true, maxRetries: 15, retryDelay: 200 });
    } catch {
      /* Firefox may still hold a file for a moment */
    }
  };
  const exited = new Promise<void>((resolve) => child.once("exit", () => (cleanup(), resolve())));
  const wsUrl = await new Promise<string>((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error("Firefox did not start its automation interface within 30 s")), 30_000);
    child.stderr!.on("data", (d) => {
      buf += String(d);
      const m = /WebDriver BiDi listening on (ws:\/\/[^\s]+)/.exec(buf);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]!.replace(/\/$/, "") + "/session");
      }
      if (buf.length > 100_000) buf = buf.slice(-10_000);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Firefox exited before it was ready (code ${code})`));
    });
  });
  return {
    wsUrl,
    exited,
    stop() {
      if (child.exitCode === null) child.kill();
    },
  };
}
