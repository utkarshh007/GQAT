# Installs the SpiderNetra Bridge for Firefox on Windows, for the current user (no administrator rights needed).
# Copies the Bridge to %LOCALAPPDATA%\SpiderNetra\bridge, writes its native-messaging manifest and registers it with
# Firefox under HKCU\Software\Mozilla\NativeMessagingHosts\spidernetra_bridge.
#   Run:        powershell -ExecutionPolicy Bypass -File install.ps1
#   Uninstall:  powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
param([switch]$Uninstall)
$ErrorActionPreference = "Stop"

$name = "spidernetra_bridge"
$extensionId = "spidernetra@netras.io"
$target = Join-Path $env:LOCALAPPDATA "SpiderNetra\bridge"
$regKey = "HKCU:\Software\Mozilla\NativeMessagingHosts\$name"

if ($Uninstall) {
  Remove-Item $regKey -Force -ErrorAction SilentlyContinue
  Remove-Item $target -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "SpiderNetra Bridge removed."
  exit 0
}

$node = (Get-Command node -ErrorAction SilentlyContinue).Source
if (-not $node) { throw "Node.js 24 or newer is required: install it from https://nodejs.org and run this again." }
$major = [int]((& $node --version).TrimStart("v").Split(".")[0])
if ($major -lt 24) { throw "Node.js 24 or newer is required (found $(& $node --version))." }

New-Item -ItemType Directory -Force (Join-Path $target "src") | Out-Null
Copy-Item (Join-Path $PSScriptRoot "src\*.ts") (Join-Path $target "src") -Force
Copy-Item (Join-Path $PSScriptRoot "package.json") $target -Force

# Firefox starts this file; it runs the Bridge with the Node.js found now (Firefox may not see the same PATH).
$launcher = Join-Path $target "spidernetra-bridge.cmd"
Set-Content -Path $launcher -Encoding ascii -Value "@echo off`r`n`"$node`" --no-warnings `"%~dp0src\main.ts`" %*"

$manifest = Join-Path $target "$name.json"
# UTF-8 without a byte-order mark (Windows PowerShell 5's -Encoding utf8 adds one, which Firefox's JSON reader refuses).
$json = @{ name = $name; description = "SpiderNetra Bridge: runs SpiderNetra scans in Firefox"; path = $launcher; type = "stdio"; allowed_extensions = @($extensionId) } | ConvertTo-Json
[System.IO.File]::WriteAllText($manifest, $json, (New-Object System.Text.UTF8Encoding $false))

New-Item -Path $regKey -Force | Out-Null
Set-ItemProperty -Path $regKey -Name "(default)" -Value $manifest

Write-Host "SpiderNetra Bridge installed in $target"
Write-Host "Registered with Firefox for the extension $extensionId. Restart Firefox if it is open."
