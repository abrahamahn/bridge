<#
.SYNOPSIS
  Syncs Bridge's chromium/ + extension/ tree, validates/applies patches, runs gn gen,
  and compiles Bridge Desktop via autoninja.
.EXAMPLE
  .\chromium\build\build.ps1 -Target chrome
  .\chromium\build\build.ps1 -Config Dev -GenOnly
#>
[CmdletBinding()]
param(
  [string]$RootDir = "C:\src\chromium",
  [string]$DepotToolsDir = "C:\src\depot_tools",
  [ValidateSet("Dev", "Release")]
  [string]$Config = "Dev",
  [string]$Target = "chrome",
  [switch]$SkipSync,
  [switch]$SkipPatches,
  [switch]$GenOnly
)

$ErrorActionPreference = "Stop"

$chromiumDir = Split-Path -Parent $PSScriptRoot
$srcDir = Join-Path $RootDir "src"
$outDir = Join-Path $srcDir "out\$Config"

if (-not (Test-Path $srcDir)) {
  throw "Chromium checkout not found at $srcDir. Run .\chromium\build\bootstrap.ps1 -InstallDepotTools -Fetch -SyncBridge first."
}

# Configure local Windows toolchain env
if ((Test-Path $DepotToolsDir) -and ($env:Path -notlike "$DepotToolsDir*")) {
  $env:Path = "$DepotToolsDir;$env:Path"
}
$env:DEPOT_TOOLS_WIN_TOOLCHAIN = "0"

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if ((Test-Path $vswhere) -and (-not $env:vs2022_install)) {
  $vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath) | Select-Object -First 1
  if ($vsPath) { $env:vs2022_install = $vsPath }
}

if (-not $SkipSync) {
  Write-Host "--> Syncing chromium/ and extension/ into $srcDir\bridge..." -ForegroundColor Cyan
  & (Join-Path $PSScriptRoot "bootstrap.ps1") -RootDir $RootDir -DepotToolsDir $DepotToolsDir -SyncBridge
}

if (-not $SkipPatches) {
  $nodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue
  if (-not $nodeCmd) { throw "node.exe not found on PATH (required for apply-patches.mjs)." }
  Write-Host "--> Validating Bridge Chromium fork tree and checking patches/series..." -ForegroundColor Cyan
  & $nodeCmd.Source (Join-Path $PSScriptRoot "apply-patches.mjs") --validate
  if ($LASTEXITCODE -ne 0) { throw "apply-patches.mjs --validate failed" }

  & $nodeCmd.Source (Join-Path $PSScriptRoot "apply-patches.mjs") --chromium-src $srcDir --check
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Patches may already be applied or conflicted; inspect git status in $srcDir." -ForegroundColor Yellow
  } else {
    & $nodeCmd.Source (Join-Path $PSScriptRoot "apply-patches.mjs") --chromium-src $srcDir
    if ($LASTEXITCODE -ne 0) { throw "apply-patches.mjs apply failed" }
  }
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$argsFile = Join-Path $outDir "args.gn"
if (-not (Test-Path $argsFile)) {
  $template = if ($Config -eq "Release") { "args.release.gn" } else { "args.dev.gn" }
  Copy-Item -Force (Join-Path $PSScriptRoot $template) $argsFile
  Write-Host "Wrote $argsFile from $template" -ForegroundColor Green
}

Push-Location $srcDir
try {
  Write-Host "--> Running gn gen out\$Config..." -ForegroundColor Cyan
  & gn.bat gen "out\$Config"
  if ($LASTEXITCODE -ne 0) { throw "gn gen failed (exit $LASTEXITCODE)" }

  if ($GenOnly) {
    Write-Host "gn gen completed (-GenOnly specified)." -ForegroundColor Green
    exit 0
  }

  Write-Host "--> Building target '$Target' with autoninja (first build can take several hours; keep laptop plugged in)..." -ForegroundColor Cyan
  & autoninja.bat -C "out\$Config" $Target
  if ($LASTEXITCODE -ne 0) { throw "autoninja build failed (exit $LASTEXITCODE)" }

  $exe = Join-Path $outDir "chrome.exe"
  if (Test-Path $exe) {
    Write-Host "`nBuild succeeded: $exe" -ForegroundColor Green
    Write-Host "Smoke launch with isolated profile:" -ForegroundColor Cyan
    Write-Host "  & `"$exe`" --user-data-dir=`"$env:LOCALAPPDATA\Bridge\User Data Dev`""
  }
} finally {
  Pop-Location
}
