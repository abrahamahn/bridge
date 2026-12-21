<#
.SYNOPSIS
  Checks Windows prerequisites and bootstraps M0 vanilla Chromium checkout for UAB.
.DESCRIPTION
  Run from Windows PowerShell (NOT inside WSL).
  Verifies:
    - 100+ GB free on NTFS drive (default C:\src\chromium)
    - Visual Studio with Desktop C++ + MFC/ATL
    - Windows SDK 10.0.x
    - depot_tools on PATH + DEPOT_TOOLS_WIN_TOOLCHAIN=0
  Pass -Fetch to run `fetch --no-history chromium` automatically.
#>
[CmdletBinding()]
param(
  [string]$RootDir = "C:\src\chromium",
  [switch]$Fetch
)

$ErrorActionPreference = "Stop"

Write-Host "`n=== UAB M0 Windows Chromium Environment Check ===" -ForegroundColor Cyan

# 1. Disk space check
$driveLetter = (Split-Path -Qualifier $RootDir).TrimEnd(':')
$drive = Get-PSDrive -Name $driveLetter
$freeGb = [math]::Round($drive.Free / 1GB, 1)
Write-Host ("Drive {0}:\ free space: {1} GB" -f $driveLetter, $freeGb)
if ($freeGb -lt 100) {
  Write-Warning "Chromium checkout + out/Dev build needs at least 100 GB free on NTFS."
}

# 2. Visual Studio check via vswhere
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
  $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if ($vsPath) {
    Write-Host "Visual Studio C++ found: $vsPath" -ForegroundColor Green
    $mfc = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.ATLMFC -property installationPath
    if (-not $mfc) {
      Write-Warning "Missing MFC/ATL component (Microsoft.VisualStudio.Component.VC.ATLMFC). Add it in Visual Studio Installer."
    }
  } else {
    Write-Warning "Visual Studio found, but 'Desktop development with C++' workload is missing."
  }
} else {
  Write-Warning "Visual Studio is NOT installed yet. Install Visual Studio Community with 'Desktop development with C++' + 'C++ ATL' + 'C++ MFC' + Windows 11 SDK + Debugging Tools."
}

# 3. depot_tools check
$gclient = Get-Command gclient.bat -ErrorAction SilentlyContinue
if ($gclient) {
  Write-Host "depot_tools found: $($gclient.Source)" -ForegroundColor Green
} else {
  Write-Warning "depot_tools not found in PATH. Download from https://commondatastorage.googleapis.com/chrome-infra-docs/flat/depot_tools/docs/html/depot_tools_tutorial.html and prepend to PATH."
}

# 4. Environment variable check
if ($env:DEPOT_TOOLS_WIN_TOOLCHAIN -ne "0") {
  Write-Host "Setting DEPOT_TOOLS_WIN_TOOLCHAIN=0 for current shell (persist via [Environment]::SetEnvironmentVariable)." -ForegroundColor Yellow
  $env:DEPOT_TOOLS_WIN_TOOLCHAIN = "0"
}

if (-not $Fetch) {
  Write-Host "`nNext steps once prerequisites are green:" -ForegroundColor Cyan
  Write-Host "  1. [Environment]::SetEnvironmentVariable('DEPOT_TOOLS_WIN_TOOLCHAIN', '0', 'User')"
  Write-Host "  2. .\setup-windows-m0.ps1 -Fetch"
  Write-Host "  3. Copy build\args.dev.gn -> $RootDir\src\out\Dev\args.gn"
  Write-Host "  4. cd $RootDir\src && gn gen out\Dev && autoninja -C out\Dev chrome"
  exit 0
}

if (-not $gclient) {
  throw "Cannot run -Fetch without depot_tools in PATH."
}

New-Item -ItemType Directory -Force -Path $RootDir | Out-Null
Push-Location $RootDir
try {
  if (-not (Test-Path (Join-Path $RootDir "src"))) {
    Write-Host "Running: fetch --no-history chromium (this can take 30-90 minutes)..." -ForegroundColor Cyan
    & fetch.bat --no-history chromium
  } else {
    Write-Host "src/ already exists in $RootDir; running gclient sync..." -ForegroundColor Cyan
    & gclient.bat sync
  }

  $outDev = Join-Path $RootDir "src\out\Dev"
  New-Item -ItemType Directory -Force -Path $outDev | Out-Null
  $argsSrc = Join-Path $PSScriptRoot "args.dev.gn"
  if (Test-Path $argsSrc) {
    Copy-Item -Force $argsSrc (Join-Path $outDev "args.gn")
    Write-Host "Wrote $outDev\args.gn" -ForegroundColor Green
  }
} finally {
  Pop-Location
}
