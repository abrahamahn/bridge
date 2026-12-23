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
  [int]$Jobs = 0,
  [double]$MinFreeRamGb = 8.0,
  [switch]$AllowBattery,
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
if (Test-Path $vswhere) {
  $vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath) | Select-Object -First 1
  $vsVer = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion) | Select-Object -First 1
  $vsEnvName = if ($vsVer -match '^18\.') { "vs2026_install" } else { "vs2022_install" }
  if ($vsPath -and -not (Get-Item -Path "Env:$vsEnvName" -ErrorAction SilentlyContinue)) {
    Set-Item -Path "Env:$vsEnvName" -Value $vsPath
  }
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

  # Safety guards: never starve laptop RAM or drain battery during multi-hour Chromium compiles
  $bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
  if ((-not $AllowBattery) -and $bat -and $bat.BatteryStatus -eq 1) {
    throw "Refusing to start autoninja while on battery ($($bat.EstimatedChargeRemaining)%). Plug in AC power or pass -AllowBattery."
  }
  $osMem = Get-CimInstance Win32_OperatingSystem
  $freeRamGb = [math]::Round($osMem.FreePhysicalMemory / 1MB, 2)
  if ($freeRamGb -lt $MinFreeRamGb) {
    throw "Refusing to start autoninja with only $freeRamGb GB free RAM (minimum $MinFreeRamGb GB). Close heavy apps or lower -MinFreeRamGb."
  }
  $effectiveJobs = if ($Jobs -gt 0) { $Jobs } else { [math]::Max(2, [math]::Min(4, [math]::Floor($freeRamGb / 2.5))) }

  Write-Host "--> Building target '$Target' with autoninja (-j $effectiveJobs, BelowNormal priority, $freeRamGb GB free RAM)..." -ForegroundColor Cyan
  $proc = Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "autoninja.bat -C out\$Config -j $effectiveJobs $Target" -NoNewWindow -PassThru
  try { $proc.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch {}
  $proc.WaitForExit()
  if ($proc.ExitCode -ne 0) { throw "autoninja build failed (exit $($proc.ExitCode))" }

  $exe = Join-Path $outDir "chrome.exe"
  if (Test-Path $exe) {
    Write-Host "`nBuild succeeded: $exe" -ForegroundColor Green
    Write-Host "Smoke launch with isolated profile:" -ForegroundColor Cyan
    Write-Host "  & `"$exe`" --user-data-dir=`"$env:LOCALAPPDATA\Bridge\User Data Dev`""
  }
} finally {
  Pop-Location
}
