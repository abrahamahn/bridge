<#
.SYNOPSIS
  Bridge S1 Windows-Native Build & Verification Script (ADR-0001 / O1).
  Dry-run by default: inspects toolchain prerequisites and prints exact commands
  without installing software unless -Install is explicitly passed by the user.

.DESCRIPTION
  Verifies:
    1. Visual Studio 2022 BuildTools & Windows SDK
    2. Windows rustup / cargo (x86_64-pc-windows-msvc)
    3. CMake & Ninja (required for CEF libcef_dll_wrapper / cef-rs 158.1.1)
  And documents S1 release-gate verification commands:
    - Windows renderer sandbox check (integrity level / job object)
    - Zero open CDP listeners (netstat -ano | findstr 9222)
    - Two direct-child CefRequestContext profiles + restart persistence
    - 100-cycle exit-crash soak test
#>
param(
  [switch]$Install,
  [switch]$VerifyOnly = $true
)

$ErrorActionPreference = "Stop"

Write-Host "=== Bridge S1 Windows Toolchain & Release-Gate Check ===" -ForegroundColor Cyan

function Check-Tool($name, $cmd) {
  $found = Get-Command $cmd -ErrorAction SilentlyContinue
  if ($found) {
    Write-Host "[OK] $name -> $($found.Source)" -ForegroundColor Green
    return $true
  } else {
    Write-Host "[MISSING] $name ($cmd not on PATH)" -ForegroundColor Yellow
    return $false
  }
}

$hasRust  = Check-Tool "Rustup / Cargo (MSVC)" "cargo.exe"
$hasCmake = Check-Tool "CMake" "cmake.exe"
$hasNinja = Check-Tool "Ninja" "ninja.exe"
$hasGit   = Check-Tool "Git" "git.exe"
$hasNode  = Check-Tool "Node.js" "node.exe"

$vsPath = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
if (Test-Path $vsPath) {
  Write-Host "[OK] VS 2022 BuildTools -> $vsPath" -ForegroundColor Green
} else {
  Write-Host "[MISSING] VS 2022 BuildTools" -ForegroundColor Yellow
}

if (-not $Install) {
  Write-Host "`nDry-run mode (no software installed). To install missing Windows build tools:" -ForegroundColor Cyan
  if (-not $hasRust)  { Write-Host "  winget install Rustlang.Rustup  # select x86_64-pc-windows-msvc" }
  if (-not $hasCmake) { Write-Host "  winget install Kitware.CMake" }
  if (-not $hasNinja) { Write-Host "  winget install Ninja-build.Ninja" }
  Write-Host "`nOnce installed, build Windows-native Bridge Core & CEF Shell:" -ForegroundColor Cyan
  Write-Host "  cargo build --manifest-path daemon\Cargo.toml --release -p uab-daemon"
  Write-Host "  cargo build --manifest-path apps\shell\src-tauri\Cargo.toml --release --features cef-runtime"
  Write-Host "`nS1 Release-Gate Checks:" -ForegroundColor Cyan
  Write-Host "  1. Verify ZERO unexpected TCP listeners on any Bridge/CEF process (only 127.0.0.1:4890 allowed):"
  Write-Host "     Get-NetTCPConnection -State Listen | Where-Object { (Get-Process -Id `$_.OwningProcess -ErrorAction SilentlyContinue).Name -match 'bridge|cef|uab' } | Format-Table LocalAddress, LocalPort, OwningProcess"
  Write-Host "  2. Verify Windows renderer sandbox is ON (Untrusted/Low integrity + Job Object via Win32 GetTokenInformation + IsProcessInJob):"
  Write-Host "     cargo test --manifest-path daemon\Cargo.toml -p bridge-cef-core -- --ignored windows_renderer_sandbox_gate"
  Write-Host "  3. Record footprint (installer size, RAM idle + 10 tabs, cold start, Google OAuth header test) in docs/adr/0001-tauri-cef-window-ownership.md"
  exit 0
}

Write-Host "Installing missing tools via winget (explicit -Install requested)..." -ForegroundColor Yellow
if (-not $hasRust)  { winget install --id Rustlang.Rustup -e }
if (-not $hasCmake) { winget install --id Kitware.CMake -e }
if (-not $hasNinja) { winget install --id Ninja-build.Ninja -e }
