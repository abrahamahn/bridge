<#
.SYNOPSIS
  Bootstraps depot_tools, fetches Chromium, checks out the pinned Bridge milestone,
  and syncs Bridge's chromium/ + extension/ trees into C:\src\chromium\src\bridge\.
.DESCRIPTION
  Run from Windows PowerShell (not inside WSL).
  Safe dry-run by default if no action switches (-InstallDepotTools, -Fetch,
  -CheckoutPinnedTag, -SyncBridge) are provided.
.EXAMPLE
  .\chromium\build\bootstrap.ps1 -InstallDepotTools -Fetch -SyncBridge
  .\chromium\build\bootstrap.ps1 -SyncBridge
#>
[CmdletBinding()]
param(
  [string]$RootDir = "C:\src\chromium",
  [string]$DepotToolsDir = "C:\src\depot_tools",
  [switch]$InstallDepotTools,
  [switch]$Fetch,
  [switch]$CheckoutPinnedTag,
  [switch]$SyncBridge,
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$chromiumDir = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent $chromiumDir
$versionFile = Join-Path $chromiumDir "VERSION.json"
$meta = Get-Content -Raw -Path $versionFile | ConvertFrom-Json
$pinnedVersion = [string]$meta.chromium.version

if (-not ($InstallDepotTools -or $Fetch -or $CheckoutPinnedTag -or $SyncBridge)) {
  Write-Host "Bridge Chromium Bootstrapper (target: Chromium $pinnedVersion)" -ForegroundColor Cyan
  Write-Host "No action flags passed (safe dry-run). Available flags:"
  Write-Host "  -InstallDepotTools   Download depot_tools to $DepotToolsDir, prepend to User PATH, set DEPOT_TOOLS_WIN_TOOLCHAIN=0 & vs2022_install"
  Write-Host "  -Fetch               Run 'fetch --no-history chromium' into $RootDir (or 'gclient sync' if src/ exists)"
  Write-Host "  -CheckoutPinnedTag   Check out refs/tags/$pinnedVersion and run 'gclient sync --with_branch_heads --with_tags'"
  Write-Host "  -SyncBridge          Mirror chromium/ + extension/ into $RootDir\src\bridge\ and stage out\Dev\args.gn"
  Write-Host "  -DryRun              Print actions without executing"
  Write-Host "`nRecommended first run (after preflight.ps1 is green for VS ATL/MFC + Debugging Tools):" -ForegroundColor Green
  Write-Host "  .\chromium\build\bootstrap.ps1 -InstallDepotTools -Fetch -SyncBridge"
  exit 0
}

function Invoke-Step($Desc, [scriptblock]$Block) {
  if ($DryRun) {
    Write-Host "[DRY-RUN] $Desc" -ForegroundColor Yellow
  } else {
    Write-Host "--> $Desc" -ForegroundColor Cyan
    & $Block
  }
}

# Auto-detect VS 2026 (18.x) or VS 2022 (17.x) install path
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsInstallPath = ""
$vsEnvName = "vs2022_install"
if (Test-Path $vswhere) {
  $vsInstallPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath) | Select-Object -First 1
  $vsVer = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion) | Select-Object -First 1
  if ($vsVer -match '^18\.') { $vsEnvName = "vs2026_install" }
}

if ($InstallDepotTools) {
  Invoke-Step "Configure DEPOT_TOOLS_WIN_TOOLCHAIN=0 and $vsEnvName" {
    $env:DEPOT_TOOLS_WIN_TOOLCHAIN = "0"
    [Environment]::SetEnvironmentVariable("DEPOT_TOOLS_WIN_TOOLCHAIN", "0", "User")
    if ($vsInstallPath) {
      Set-Item -Path "Env:$vsEnvName" -Value $vsInstallPath
      [Environment]::SetEnvironmentVariable($vsEnvName, $vsInstallPath, "User")
    }
  }

  if (-not (Test-Path (Join-Path $DepotToolsDir "gclient.bat"))) {
    Invoke-Step "Download and extract Google depot_tools into $DepotToolsDir" {
      $zipPath = Join-Path $env:TEMP "depot_tools.zip"
      New-Item -ItemType Directory -Force -Path $DepotToolsDir | Out-Null
      Invoke-WebRequest -Uri "https://storage.googleapis.com/chrome-infra/depot_tools.zip" -OutFile $zipPath -UseBasicParsing
      Expand-Archive -Path $zipPath -DestinationPath $DepotToolsDir -Force
      Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
    }
  } else {
    Write-Host "[OK] depot_tools already present at $DepotToolsDir" -ForegroundColor Green
  }

  Invoke-Step "Prepend $DepotToolsDir to User PATH and bootstrap gclient" {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @($userPath -split ";" | Where-Object { $_ -and $_ -ne $DepotToolsDir })
    $newUserPath = (@($DepotToolsDir) + $parts) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
    if ($env:Path -notlike "$DepotToolsDir*") {
      $env:Path = "$DepotToolsDir;$env:Path"
    }
    & (Join-Path $DepotToolsDir "gclient.bat") --version
  }
}

# Ensure depot_tools is on current process PATH
if ((Test-Path $DepotToolsDir) -and ($env:Path -notlike "$DepotToolsDir*")) {
  $env:Path = "$DepotToolsDir;$env:Path"
}
$env:DEPOT_TOOLS_WIN_TOOLCHAIN = "0"
if ($vsInstallPath -and -not (Get-Item -Path "Env:$vsEnvName" -ErrorAction SilentlyContinue)) {
  Set-Item -Path "Env:$vsEnvName" -Value $vsInstallPath
}

if ($Fetch) {
  $fetchBat = Get-Command fetch.bat -ErrorAction SilentlyContinue
  if (-not $fetchBat -and -not $DryRun) {
    throw "fetch.bat not found. Re-run with -InstallDepotTools or add depot_tools to PATH."
  }

  Invoke-Step "Fetch/sync Chromium source in $RootDir (this takes 30-90 minutes on first run)" {
    New-Item -ItemType Directory -Force -Path $RootDir | Out-Null
    Push-Location $RootDir
    try {
      if (-not (Test-Path (Join-Path $RootDir "src\.git"))) {
        & fetch.bat --no-history chromium
        if ($LASTEXITCODE -ne 0) { throw "fetch chromium failed (exit $LASTEXITCODE)" }
      } else {
        Write-Host "src/ already exists; running gclient sync..." -ForegroundColor Cyan
        Push-Location (Join-Path $RootDir "src")
        try {
          & gclient.bat sync
          if ($LASTEXITCODE -ne 0) { throw "gclient sync failed (exit $LASTEXITCODE)" }
        } finally { Pop-Location }
      }
    } finally {
      Pop-Location
    }
  }
}

if ($CheckoutPinnedTag) {
  $srcDir = Join-Path $RootDir "src"
  Invoke-Step "Check out pinned Chromium tag $pinnedVersion and run gclient sync" {
    if (-not (Test-Path $srcDir)) { throw "Chromium src dir not found at $srcDir. Run -Fetch first." }
    Push-Location $srcDir
    try {
      & git.exe fetch origin "refs/tags/${pinnedVersion}:refs/tags/${pinnedVersion}" --depth 1
      if ($LASTEXITCODE -ne 0) { throw "git fetch tag $pinnedVersion failed" }
      & git.exe checkout -B "bridge-m$($meta.chromium.milestone)" "refs/tags/$pinnedVersion"
      if ($LASTEXITCODE -ne 0) { throw "git checkout tag $pinnedVersion failed" }
      & gclient.bat sync --with_branch_heads --with_tags
      if ($LASTEXITCODE -ne 0) { throw "gclient sync failed" }
    } finally {
      Pop-Location
    }
  }
}

if ($SyncBridge) {
  $srcDir = Join-Path $RootDir "src"
  $bridgeTarget = Join-Path $srcDir "bridge"
  $extSource = Join-Path $repoRoot "extension"
  $extTarget = Join-Path $bridgeTarget "extension"
  $outDevDir = Join-Path $srcDir "out\Dev"

  Invoke-Step "Mirror chromium/ and extension/ into $bridgeTarget and write out\Dev\args.gn" {
    if (-not (Test-Path $srcDir)) { throw "Chromium src dir not found at $srcDir. Run -Fetch first." }
    New-Item -ItemType Directory -Force -Path $bridgeTarget | Out-Null
    & robocopy.exe $chromiumDir $bridgeTarget /MIR /XD extension .git /NFL /NDL /NJH /NJS /NC /NS | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy chromium/ failed (exit $LASTEXITCODE)" }

    New-Item -ItemType Directory -Force -Path $extTarget | Out-Null
    & robocopy.exe $extSource $extTarget /MIR /XD .git /NFL /NDL /NJH /NJS /NC /NS | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy extension/ failed (exit $LASTEXITCODE)" }

    New-Item -ItemType Directory -Force -Path $outDevDir | Out-Null
    $argsDest = Join-Path $outDevDir "args.gn"
    if (-not (Test-Path $argsDest)) {
      Copy-Item -Force (Join-Path $PSScriptRoot "args.dev.gn") $argsDest
      Write-Host "Wrote $argsDest" -ForegroundColor Green
    } else {
      Write-Host "Preserved existing $argsDest" -ForegroundColor Gray
    }
  }
}

Write-Host "`nBootstrap step complete." -ForegroundColor Green
