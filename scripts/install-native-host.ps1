<#
.SYNOPSIS
  Registers the UAB Chrome Native Messaging Host (`dev.uab.host`) for Chrome / Chromium / Edge.
.DESCRIPTION
  Run from Windows PowerShell. Pass the unpacked Chrome Extension ID shown at chrome://extensions.
  By default, wraps the WSL2 Rust `uab-daemon --native-host` binary via a tiny `.cmd` launcher,
  or point `-NativeBinary` to a native Windows `uab-daemon.exe` once compiled on Windows.
.EXAMPLE
  .\install-native-host.ps1 -ExtensionId "abcdefghijklmnopabcdefghijklmnop"
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$ExtensionId,
  [string]$WslDistro = "Ubuntu-24.04",
  [string]$WslDaemonPath = "/home/$env:USERNAME/projects/main/bridge/daemon/target/debug/uab-daemon",
  [string]$NativeBinary = "",
  [int]$Port = 4890
)

$ErrorActionPreference = "Stop"

$hostName = "dev.uab.host"
$installDir = Join-Path $env:LOCALAPPDATA "UAB\NativeHost"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null

$hostPath = ""
if ($NativeBinary -and (Test-Path $NativeBinary)) {
  $launcher = Join-Path $installDir "uab-native-host.cmd"
  "@echo off`r`n`"$NativeBinary`" --native-host --port $Port`r`n" | Set-Content -Path $launcher -Encoding ASCII
  $hostPath = $launcher
} else {
  $launcher = Join-Path $installDir "uab-native-host.cmd"
  "@echo off`r`nwsl.exe -d $WslDistro -- $WslDaemonPath --native-host --port $Port`r`n" | Set-Content -Path $launcher -Encoding ASCII
  $hostPath = $launcher
}

$manifest = @{
  name = $hostName
  description = "UAB (Universal Agent Browser) Native Messaging Host"
  path = $hostPath
  type = "stdio"
  allowed_origins = @("chrome-extension://$ExtensionId/")
}

$manifestPath = Join-Path $installDir "$hostName.json"
$manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8

$regKeys = @(
  "HKCU:\Software\Bridge\NativeMessagingHosts\$hostName",
  "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$hostName",
  "HKCU:\Software\Chromium\NativeMessagingHosts\$hostName",
  "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$hostName"
)

foreach ($key in $regKeys) {
  New-Item -Path $key -Force | Out-Null
  Set-ItemProperty -Path $key -Name "(Default)" -Value $manifestPath
}

Write-Host "Installed UAB Native Messaging Host:" -ForegroundColor Green
Write-Host "  Manifest : $manifestPath"
Write-Host "  Launcher : $hostPath"
Write-Host "  Origin   : chrome-extension://$ExtensionId/"
