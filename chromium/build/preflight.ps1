<#
.SYNOPSIS
  Checks Windows prerequisites for building Bridge Desktop (Thin Chromium Fork, M0+).
.DESCRIPTION
  Read-only preflight check. Run from Windows PowerShell (not inside WSL).
  Verifies NTFS disk space, RAM, LongPathsEnabled, Visual Studio 2022 C++ + ATL/MFC,
  Windows 11 SDK + Debugging Tools (x64), depot_tools, environment variables, Git,
  Node.js, and optional Windows Rust (for native M2 uab-daemon.exe).
  Prints exact copy-paste remediation commands for any missing prerequisite.
.EXAMPLE
  .\chromium\build\preflight.ps1
  .\chromium\build\preflight.ps1 -Json
#>
[CmdletBinding()]
param(
  [string]$RootDir = "C:\src\chromium",
  [string]$DepotToolsDir = "C:\src\depot_tools",
  [switch]$Json
)

$ErrorActionPreference = "Stop"

$chromiumDir = Split-Path -Parent $PSScriptRoot
$versionFile = Join-Path $chromiumDir "VERSION.json"
$meta = Get-Content -Raw -Path $versionFile | ConvertFrom-Json

$minDiskGb = [double]$meta.windows.minFreeDiskGb
$minRamGb = [double]$meta.windows.recommendedRamGb
$targetSdk = [string]$meta.windows.windowsSdkVersion

$checks = [System.Collections.Generic.List[object]]::new()
function Add-Check {
  param(
    [string]$Name,
    [ValidateSet("PASS", "FAIL", "WARN")][string]$Status,
    [string]$Detail,
    [string]$Fix = "",
    [bool]$RequiredForM0 = $true
  )
  $checks.Add([pscustomobject]@{
    name = $Name
    status = $Status
    detail = $Detail
    fix = $Fix
    requiredForM0 = $RequiredForM0
  }) | Out-Null
}

# 1. NTFS Disk Space
$driveLetter = (Split-Path -Qualifier $RootDir).TrimEnd(':')
$drive = Get-PSDrive -Name $driveLetter -ErrorAction SilentlyContinue
if ($drive) {
  $freeGb = [math]::Round($drive.Free / 1GB, 1)
  if ($freeGb -ge $minDiskGb) {
    Add-Check "NTFS Free Disk (${driveLetter}:\)" "PASS" "$freeGb GB free (need >= $minDiskGb GB)"
  } else {
    Add-Check "NTFS Free Disk (${driveLetter}:\)" "FAIL" "$freeGb GB free (need >= $minDiskGb GB)" "Free at least $([math]::Ceiling($minDiskGb - $freeGb)) GB on ${driveLetter}:\ or pass -RootDir to another NTFS drive."
  }
} else {
  Add-Check "NTFS Free Disk (${driveLetter}:\)" "FAIL" "Drive ${driveLetter}:\ not found" "Pass -RootDir on an available NTFS drive."
}

# 2. RAM & CPU
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
if ($ramGb -ge $minRamGb) {
  Add-Check "CPU & RAM" "PASS" "$($cpu.Name.Trim()) ($($cpu.NumberOfLogicalProcessors) threads) | $ramGb GB RAM"
} else {
  Add-Check "CPU & RAM" "WARN" "$ramGb GB RAM (Chromium recommends >= $minRamGb GB)" "Close heavy apps during autoninja or lower -j parallelism." $false
}

# 3. Windows Long Paths
$lp = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name LongPathsEnabled -ErrorAction SilentlyContinue).LongPathsEnabled
if ($lp -eq 1) {
  Add-Check "Windows Long Paths" "PASS" "LongPathsEnabled = 1"
} else {
  Add-Check "Windows Long Paths" "FAIL" "LongPathsEnabled = $lp" 'Run elevated PowerShell: Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name LongPathsEnabled -Value 1'
}

# 4. Visual Studio 2026 / 2022 + C++ + ATL/MFC (Chromium 159 supports 2026 [18.0] & 2022 [17.0])
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsInstallPath = ""
$vsMajor = ""
$vsSetupExe = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\setup.exe"
if (Test-Path $vswhere) {
  $vsInstallPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath) | Select-Object -First 1
  $vsVer = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion) | Select-Object -First 1
  if ($vsVer -match '^18\.') { $vsMajor = "2026" } elseif ($vsVer -match '^17\.') { $vsMajor = "2022" }
  if ($vsInstallPath) {
    Add-Check "Visual Studio C++ ($vsMajor)" "PASS" "$vsInstallPath ($vsVer)"
  } else {
    Add-Check "Visual Studio C++" "FAIL" "VS Installer found, but VC.Tools.x86.x64 missing" 'Install "Desktop development with C++" in Visual Studio Installer.'
  }

  $atlmfcPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.ATLMFC -property installationPath) | Select-Object -First 1
  if ($atlmfcPath) {
    Add-Check "VS ATL/MFC (VC.ATLMFC)" "PASS" "Installed"
  } else {
    $fixCmd = if ($vsInstallPath -and (Test-Path $vsSetupExe)) {
      "& `"$vsSetupExe`" modify --installPath `"$vsInstallPath`" --add Microsoft.VisualStudio.Component.VC.ATLMFC --passive --norestart"
    } else {
      "Open Visual Studio Installer -> Modify -> Individual components -> check 'C++ ATL' and 'C++ MFC'."
    }
    Add-Check "VS ATL/MFC (VC.ATLMFC)" "FAIL" "Missing Microsoft.VisualStudio.Component.VC.ATLMFC" $fixCmd
  }
} else {
  Add-Check "Visual Studio C++" "FAIL" "Visual Studio not installed" "winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override `"--add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.ATLMFC --includeRecommended --passive`""
  Add-Check "VS ATL/MFC (VC.ATLMFC)" "FAIL" "Visual Studio not installed" "Included in Visual Studio install command above."
}

# 5. Windows 11 SDK (matches Chromium build/vs_toolchain.py SDK_VERSION)
$sdkInclude = "${env:ProgramFiles(x86)}\Windows Kits\10\Include\$targetSdk"
$sdkShort = ($targetSdk -split '\.')[0..2] -join '.'
if (Test-Path $sdkInclude) {
  Add-Check "Windows SDK $targetSdk" "PASS" $sdkInclude
} else {
  Add-Check "Windows SDK $targetSdk" "FAIL" "Missing $sdkInclude" "winget install --id Microsoft.WindowsSDK.$sdkShort -e"
}

# 6. Debugging Tools for Windows (x64) — required by Chromium build/vs_toolchain.py
$cdbExe = "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\x64\cdb.exe"
$dbghelp = "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\x64\dbghelp.dll"
if ((Test-Path $cdbExe) -and (Test-Path $dbghelp)) {
  Add-Check "Debugging Tools for Windows (x64)" "PASS" (Split-Path -Parent $cdbExe)
} else {
  Add-Check "Debugging Tools for Windows (x64)" "FAIL" "Missing Windows Kits\10\Debuggers\x64 (dbghelp.dll/cdb.exe)" 'Settings -> Installed apps -> "Windows Software Development Kit" -> Modify -> Change -> check "Debugging Tools for Windows".'
}

# 7. depot_tools
$gclientCmd = Get-Command gclient.bat -ErrorAction SilentlyContinue
$depotLocal = Join-Path $DepotToolsDir "gclient.bat"
if ($gclientCmd) {
  Add-Check "depot_tools" "PASS" $gclientCmd.Source
} elseif (Test-Path $depotLocal) {
  Add-Check "depot_tools" "WARN" "Found at $DepotToolsDir but not on PATH" "Prepend $DepotToolsDir to User PATH (or run bootstrap.ps1 -InstallDepotTools)." $true
} else {
  Add-Check "depot_tools" "FAIL" "Not installed (expected at $DepotToolsDir)" ".\chromium\build\bootstrap.ps1 -InstallDepotTools"
}

# 8. Environment variables (DEPOT_TOOLS_WIN_TOOLCHAIN & vs2022_install)
if ($env:DEPOT_TOOLS_WIN_TOOLCHAIN -eq "0") {
  Add-Check "DEPOT_TOOLS_WIN_TOOLCHAIN" "PASS" "0 (local VS toolchain)"
} else {
  Add-Check "DEPOT_TOOLS_WIN_TOOLCHAIN" "FAIL" "Not set to 0 (current: '$($env:DEPOT_TOOLS_WIN_TOOLCHAIN)')" "[Environment]::SetEnvironmentVariable('DEPOT_TOOLS_WIN_TOOLCHAIN', '0', 'User')"
}

if ($vsInstallPath) {
  $vsEnvName = if ($vsMajor -eq "2026") { "vs2026_install" } else { "vs2022_install" }
  $curVal = [Environment]::GetEnvironmentVariable($vsEnvName)
  if ($curVal -eq $vsInstallPath) {
    Add-Check "$vsEnvName" "PASS" $curVal
  } else {
    Add-Check "$vsEnvName" "WARN" "Not set (helps Chromium vs_toolchain.py locate VS $vsMajor)" "[Environment]::SetEnvironmentVariable('$vsEnvName', '$vsInstallPath', 'User')" $false
  }
}

# 8b. Power & live free RAM (informational guard for full compile)
$osMem = Get-CimInstance Win32_OperatingSystem
$freeMemGb = [math]::Round($osMem.FreePhysicalMemory / 1MB, 1)
$bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
$onBattery = ($bat -and $bat.BatteryStatus -eq 1)
if ($onBattery) {
  Add-Check "Power & Free RAM" "WARN" "On battery ($($bat.EstimatedChargeRemaining)%) | $freeMemGb GB free RAM" "Plug in AC power before running autoninja (build.ps1 blocks compile on battery by default)." $false
} elseif ($freeMemGb -lt 8) {
  Add-Check "Power & Free RAM" "WARN" "AC power | $freeMemGb GB free RAM (< 8 GB)" "Close heavy builds/apps before autoninja or lower -Jobs." $false
} else {
  Add-Check "Power & Free RAM" "PASS" "AC power | $freeMemGb GB free RAM"
}

# 9. Git, Node.js, and optional Windows Rust
$gitCmd = Get-Command git.exe -ErrorAction SilentlyContinue
if ($gitCmd) {
  Add-Check "Git for Windows" "PASS" $gitCmd.Source
} else {
  Add-Check "Git for Windows" "FAIL" "git.exe not found" "winget install --id Git.Git -e"
}

$nodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue
if ($nodeCmd) {
  Add-Check "Node.js (patch validator)" "PASS" $nodeCmd.Source
} else {
  Add-Check "Node.js (patch validator)" "WARN" "node.exe not found on Windows" "winget install --id OpenJS.NodeJS.LTS -e" $false
}

$cargoCmd = Get-Command cargo.exe -ErrorAction SilentlyContinue
if ($cargoCmd) {
  Add-Check "Rust MSVC (optional, M2 daemon)" "PASS" $cargoCmd.Source "" $false
} else {
  Add-Check "Rust MSVC (optional, M2 daemon)" "WARN" "Not installed on Windows yet (needed in M2 for native uab-daemon.exe)" "winget install --id Rustlang.Rustup -e" $false
}

$m0Blockers = @($checks | Where-Object { $_.requiredForM0 -and $_.status -ne "PASS" })
$readyForM0 = ($m0Blockers.Count -eq 0)

if ($Json) {
  [pscustomobject]@{
    product = $meta.product
    chromiumVersion = $meta.chromium.version
    rootDir = $RootDir
    readyForM0 = $readyForM0
    m0BlockerCount = $m0Blockers.Count
    checks = $checks
  } | ConvertTo-Json -Depth 5
  if (-not $readyForM0) { exit 2 }
  exit 0
}

Write-Host "`n=== Bridge Desktop (Chromium $($meta.chromium.version)) — Windows M0 Preflight ===" -ForegroundColor Cyan
foreach ($c in $checks) {
  $color = switch ($c.status) {
    "PASS" { "Green" }
    "WARN" { "Yellow" }
    default { "Red" }
  }
  $tag = "[{0,-4}]" -f $c.status
  Write-Host ("{0} {1,-36} {2}" -f $tag, $c.name, $c.detail) -ForegroundColor $color
}

if ($readyForM0) {
  Write-Host "`nALL M0 PREREQUISITES PASSED. Ready to bootstrap & build:" -ForegroundColor Green
  Write-Host "  .\chromium\build\bootstrap.ps1 -Fetch -SyncBridge"
  Write-Host "  .\chromium\build\build.ps1 -Target chrome"
  exit 0
}

Write-Host "`nMissing $($m0Blockers.Count) M0 prerequisite(s). Run these remediation steps in Windows PowerShell:" -ForegroundColor Yellow
$i = 1
foreach ($b in $m0Blockers) {
  Write-Host ("  {0}. {1}:" -f $i, $b.name) -ForegroundColor White
  Write-Host ("     {0}" -f $b.fix) -ForegroundColor Gray
  $i++
}
$warnings = @($checks | Where-Object { -not $_.requiredForM0 -and $_.status -ne "PASS" -and $_.fix })
if ($warnings.Count -gt 0) {
  Write-Host "`nRecommended / M2 optional items:" -ForegroundColor Cyan
  foreach ($w in $warnings) {
    Write-Host ("  - {0}: {1}" -f $w.name, $w.fix) -ForegroundColor Gray
  }
}
exit 2
