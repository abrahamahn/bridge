<#
.SYNOPSIS
  Launches Bridge Universal Agent Browser natively on Windows (Electron Chromium)
  and ensures the Rust MCP/OS daemon is running on localhost:4890.
.DESCRIPTION
  Syncs apps/browser from this repo into %LOCALAPPDATA%\BridgeBrowser (fast native NTFS),
  installs Windows Electron on first run, starts uab-daemon in WSL2 if port 4890 is offline,
  and opens the Bridge Browser desktop window.
#>
[CmdletBinding()]
param(
  [string]$WslDistro = "Ubuntu-24.04",
  [int]$DaemonPort = 4890,
  [string]$Url = "",
  [switch]$NoAutoDaemon
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$srcBrowser = Join-Path $repoRoot "apps\browser"
$winDir = Join-Path $env:LOCALAPPDATA "BridgeBrowser"

New-Item -ItemType Directory -Force -Path $winDir | Out-Null

Write-Host "Syncing Bridge Browser shell -> $winDir" -ForegroundColor Cyan
Copy-Item -Force (Join-Path $srcBrowser "package.json") $winDir
Copy-Item -Force (Join-Path $srcBrowser "main.js") $winDir
Copy-Item -Force (Join-Path $srcBrowser "preload.js") $winDir
$rendererDst = Join-Path $winDir "renderer"
New-Item -ItemType Directory -Force -Path $rendererDst | Out-Null
Copy-Item -Force -Recurse (Join-Path $srcBrowser "renderer\*") $rendererDst

# Install native Windows Electron on first launch
$electronExe = Join-Path $winDir "node_modules\electron\dist\electron.exe"
if (-not (Test-Path $electronExe)) {
  Write-Host "Installing Windows Electron runtime (first launch only)..." -ForegroundColor Cyan
  Push-Location $winDir
  try {
    & npm.cmd install --no-audit --no-fund
  } finally {
    Pop-Location
  }
}

# Start Rust uab-daemon in WSL2 automatically if port 4890 is not listening
if (-not $NoAutoDaemon) {
  $daemonUp = $false
  try {
    $resp = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$DaemonPort/api/health" -TimeoutSec 1
    if ($resp.StatusCode -eq 200) { $daemonUp = $true }
  } catch {}

  if (-not $daemonUp) {
    Write-Host "Starting Rust uab-daemon on 127.0.0.1:$DaemonPort in WSL2..." -ForegroundColor Cyan
    $wslRepo = (& wsl.exe -d $WslDistro -- wslpath -u "$repoRoot").Trim()
    Start-Process -FilePath "wsl.exe" -WindowStyle Minimized -ArgumentList @(
      "-d", $WslDistro, "--", "bash", "-lc",
      "cd '$wslRepo/daemon' && (test -x ./target/debug/uab-daemon || cargo build -p uab-daemon) && ./target/debug/uab-daemon --port $DaemonPort"
    )
    for ($i = 0; $i -lt 25; $i++) {
      Start-Sleep -Milliseconds 300
      try {
        $resp = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$DaemonPort/api/health" -TimeoutSec 1
        if ($resp.StatusCode -eq 200) { break }
      } catch {}
    }
  }
}

$launchArgs = @($winDir, "--daemon-url=http://127.0.0.1:$DaemonPort")
if ($Url) { $launchArgs += "--url=$Url" }

Write-Host "Launching Bridge Universal Agent Browser..." -ForegroundColor Green
Start-Process -FilePath $electronExe -ArgumentList $launchArgs -WorkingDirectory $winDir
