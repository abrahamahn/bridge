<#
.SYNOPSIS
  Launches Bridge Desktop (native Windows uab-daemon.exe + Bridge Chromium fork)
  with an isolated %LOCALAPPDATA%\Bridge\User Data Dev profile and zero open debug ports.
.EXAMPLE
  .\chromium\build\launch-bridge.ps1
  .\chromium\build\launch-bridge.ps1 -CorePort 4890
#>
[CmdletBinding()]
param(
  [string]$ChromiumRoot = "C:\src\chromium",
  [int]$CorePort = 4890,
  [string]$ProfileDir = "$env:LOCALAPPDATA\Bridge\User Data Dev"
)

$ErrorActionPreference = "Stop"

$chromiumDir = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent $chromiumDir
$extDir = Join-Path $repoRoot "extension"
$uiDir = Join-Path $repoRoot "daemon\ui"

# 1. Locate native Windows uab-daemon.exe
$daemonCandidates = @(
  (Join-Path $repoRoot "daemon\target\x86_64-pc-windows-msvc\release\uab-daemon.exe"),
  (Join-Path $repoRoot "daemon\target\release\uab-daemon.exe"),
  "C:\src\bridge-win-build\target\release\uab-daemon.exe"
)
$daemonExe = $daemonCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $daemonExe) {
  throw "Native Windows uab-daemon.exe not found. Build it first with Windows cargo build --release."
}

# 2. Check if Core is already listening on $CorePort, otherwise launch it natively on Windows
$coreUrl = "http://127.0.0.1:$CorePort"
$coreUp = $false
try {
  $resp = Invoke-WebRequest -Uri "$coreUrl/api/health" -TimeoutSec 2 -UseBasicParsing
  if ($resp.StatusCode -eq 200) { $coreUp = $true }
} catch {}

if (-not $coreUp) {
  Write-Host "--> Starting native Windows Bridge Core ($daemonExe) on $coreUrl..." -ForegroundColor Cyan
  $env:UAB_UI_DIR = $uiDir
  Start-Process -FilePath $daemonExe -ArgumentList "--host", "127.0.0.1", "--port", "$CorePort" -WindowStyle Minimized | Out-Null
  for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 250
    try {
      $r = Invoke-WebRequest -Uri "$coreUrl/api/health" -TimeoutSec 2 -UseBasicParsing
      if ($r.StatusCode -eq 200) { $coreUp = $true; break }
    } catch {}
  }
  if (-not $coreUp) {
    throw "Bridge Core failed to become healthy on $coreUrl"
  }
}

# 3. Prefer compiled Bridge Chromium fork binary; fallback to system Chrome with isolated Bridge profile
$forkExe = Join-Path $ChromiumRoot "src\out\Dev\chrome.exe"
$browserExe = $null
if (Test-Path $forkExe) {
  $browserExe = $forkExe
  Write-Host "--> Launching Bridge Chromium Fork: $browserExe" -ForegroundColor Green
} else {
  $chromeCandidates = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
  )
  $browserExe = $chromeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $browserExe) {
    throw "Neither Bridge Chromium fork ($forkExe) nor system Chrome was found."
  }
  Write-Host "--> Bridge fork binary not compiled yet; launching isolated Bridge session via Chrome." -ForegroundColor Yellow
}

New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null
$browserArgs = @(
  "--user-data-dir=$ProfileDir",
  "--load-extension=$extDir",
  "--no-first-run",
  $coreUrl
)
Start-Process -FilePath $browserExe -ArgumentList $browserArgs | Out-Null
Write-Host "Bridge ready at $coreUrl (profile: $ProfileDir)" -ForegroundColor Green
