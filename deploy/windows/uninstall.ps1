<#
.SYNOPSIS
  Safe uninstaller for AgentFirewall v1.0.0 on Windows.
.DESCRIPTION
  Requires explicit -ConfirmUninstall to remove runtime files.
  Preserves user data, backups, and policy.yaml under %USERPROFILE%\.agentfirewall
  unless -PurgeData is explicitly provided.
#>
[CmdletBinding()]
param(
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "AgentFirewall"),
  [string]$HomeDir = (Join-Path $env:USERPROFILE ".agentfirewall"),
  [switch]$ConfirmUninstall,
  [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $ConfirmUninstall) {
  Write-Host "Uninstall refused without -ConfirmUninstall." -ForegroundColor Yellow
  Write-Host "Would remove app dir: $InstallDir"
  if ($PurgeData) {
    Write-Host "Would ALSO DELETE all data, backups, and policy in: $HomeDir" -ForegroundColor Red
  } else {
    Write-Host "Would preserve data, backups, and policy in: $HomeDir"
  }
  exit 1
}

$resolvedInstall = [System.IO.Path]::GetFullPath($InstallDir)
$rootPath = [System.IO.Path]::GetPathRoot($resolvedInstall)
if ([string]::IsNullOrWhiteSpace($resolvedInstall) -or $resolvedInstall.TrimEnd('\') -eq $rootPath.TrimEnd('\') -or $resolvedInstall.TrimEnd('\') -eq $env:USERPROFILE.TrimEnd('\')) {
  throw "Refusing to uninstall unsafe directory: $resolvedInstall"
}

$venvPy = Join-Path $InstallDir "venv\Scripts\python.exe"
if (Test-Path -LiteralPath $venvPy) {
  Write-Host "[AgentFirewall] Stopping managed engine (if running)..."
  & $venvPy -m proxy.cli stop --home $HomeDir | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Warning "Engine stop reported non-zero exit ($LASTEXITCODE); verify no process is holding files."
  }

  $argsList = @("-m", "proxy.cli", "uninstall", "--home", $HomeDir, "--confirm")
  if ($PurgeData) { $argsList += "--purge-data" }
  & $venvPy @argsList
  if ($LASTEXITCODE -ne 0) {
    throw "AgentFirewall uninstall failed (exit $LASTEXITCODE)."
  }
}

if (Test-Path -LiteralPath $InstallDir) {
  Write-Host "[AgentFirewall] Removing application directory: $InstallDir"
  Remove-Item -LiteralPath $InstallDir -Recurse -Force
}

Write-Host "[AgentFirewall] Uninstall complete."
if (-not $PurgeData) {
  Write-Host "Preserved user data/policy/backups in: $HomeDir"
}
