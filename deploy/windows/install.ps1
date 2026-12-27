<#
.SYNOPSIS
  User-level Windows installer for AgentFirewall v1.0.0.
.DESCRIPTION
  Installs AgentFirewall into %LOCALAPPDATA%\AgentFirewall\app with an isolated Python
  virtual environment, applies restrictive NTFS ACLs to %USERPROFILE%\.agentfirewall,
  and initializes credentials, policy, and SQLite stores via `agentfirewall init`.
  Preserves existing configuration and audit data during upgrades.
  Rolls back the staged application directory on interrupted installation.
.PARAMETER WheelPath
  Optional path to a pre-built agentfirewall-*.whl file. If omitted, installs from the
  repository root containing this script.
.PARAMETER InstallDir
  Target application directory (default: $env:LOCALAPPDATA\AgentFirewall).
.PARAMETER HomeDir
  Target AgentFirewall data/config home (default: $env:USERPROFILE\.agentfirewall).
.PARAMETER SkipInit
  Install package without running `agentfirewall init`.
.PARAMETER SkipStart
  Initialize without starting the background engine.
#>
[CmdletBinding()]
param(
  [string]$WheelPath = "",
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "AgentFirewall"),
  [string]$HomeDir = (Join-Path $env:USERPROFILE ".agentfirewall"),
  [switch]$SkipInit,
  [switch]$SkipStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step([string]$Message) {
  Write-Host "[AgentFirewall] $Message" -ForegroundColor Cyan
}

function Find-Python {
  foreach ($candidate in @("python", "python3", "py")) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if (-not $cmd) { continue }
    $verOut = if ($candidate -eq "py") {
      & $cmd.Source -3 -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')" 2>$null
    } else {
      & $cmd.Source -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')" 2>$null
    }
    if ($LASTEXITCODE -eq 0 -and $verOut) {
      $parts = $verOut.Trim().Split(".")
      if ([int]$parts[0] -gt 3 -or ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 11)) {
        return @{ Executable = $cmd.Source; IsPyLauncher = ($candidate -eq "py"); Version = $verOut.Trim() }
      }
    }
  }
  throw "Python 3.11+ was not found on PATH. Install Python 3.11+ or provide a bundled runtime."
}

function Set-OwnerOnlyAcl([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return }
  $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  if (Test-Path -LiteralPath $Path -PathType Container) {
    & icacls $Path /inheritance:r /grant:r "*${sid}:(OI)(CI)F" | Out-Null
  } else {
    & icacls $Path /inheritance:r /grant:r "*${sid}:F" | Out-Null
  }
  if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply owner-only NTFS ACL to '$Path' (icacls exit $LASTEXITCODE)."
  }
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) { throw "InstallDir must not be empty." }
if ([string]::IsNullOrWhiteSpace($HomeDir)) { throw "HomeDir must not be empty." }

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$installSource = if ($WheelPath) { (Resolve-Path -LiteralPath $WheelPath).Path } else { $repoRoot }
$venvDir = Join-Path $InstallDir "venv"
$stagingDir = Join-Path $InstallDir ("venv.staging." + [guid]::NewGuid().ToString("N").Substring(0, 8))
$backupDir = Join-Path $InstallDir ("venv.backup." + (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ"))
$swapped = $false

Write-Step "Locating Python 3.11+ runtime..."
$py = Find-Python
Write-Step "Using Python $($py.Version) ($($py.Executable))"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $HomeDir | Out-Null
Set-OwnerOnlyAcl $HomeDir

try {
  Write-Step "Creating isolated virtual environment..."
  if ($py.IsPyLauncher) {
    & $py.Executable -3 -m venv $stagingDir
  } else {
    & $py.Executable -m venv $stagingDir
  }
  if ($LASTEXITCODE -ne 0) { throw "Failed to create virtual environment." }

  $stagingPython = Join-Path $stagingDir "Scripts\python.exe"
  $stagingCli = Join-Path $stagingDir "Scripts\agentfirewall.exe"

  Write-Step "Installing AgentFirewall from $installSource..."
  & $stagingPython -m pip install --upgrade pip --quiet
  & $stagingPython -m pip install $installSource
  if ($LASTEXITCODE -ne 0) { throw "pip install failed." }

  if (Test-Path -LiteralPath $venvDir) {
    $oldPy = Join-Path $venvDir "Scripts\python.exe"
    if (Test-Path -LiteralPath $oldPy) {
      Write-Step "Stopping existing managed engine before upgrade..."
      & $oldPy -m proxy.cli stop --home $HomeDir | Out-Null
    }
    Write-Step "Backing up existing runtime to $backupDir..."
    Move-Item -LiteralPath $venvDir -Destination $backupDir
  }
  Move-Item -LiteralPath $stagingDir -Destination $venvDir
  $swapped = $true

  if (Test-Path -LiteralPath $backupDir) {
    Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction SilentlyContinue
  }
} catch {
  Write-Warning "Installation interrupted: $($_.Exception.Message)"
  if (Test-Path -LiteralPath $stagingDir) {
    Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
  }
  if (-not $swapped -and (Test-Path -LiteralPath $backupDir) -and -not (Test-Path -LiteralPath $venvDir)) {
    Write-Step "Rolling back previous runtime..."
    Move-Item -LiteralPath $backupDir -Destination $venvDir
  }
  throw
}

$afwExe = Join-Path $venvDir "Scripts\agentfirewall.exe"
$afwPy = Join-Path $venvDir "Scripts\python.exe"

if (-not $SkipInit) {
  Write-Step "Initializing configuration, policy, credentials, and databases in $HomeDir..."
  & $afwPy -m proxy.cli init --home $HomeDir
  if ($LASTEXITCODE -ne 0) { throw "agentfirewall init failed." }
  Set-OwnerOnlyAcl $HomeDir
  $cfgEnv = Join-Path $HomeDir "config.env"
  if (Test-Path -LiteralPath $cfgEnv) { Set-OwnerOnlyAcl $cfgEnv }
  $dataDir = Join-Path $HomeDir "data"
  if (Test-Path -LiteralPath $dataDir) { Set-OwnerOnlyAcl $dataDir }
}

if (-not $SkipInit -and -not $SkipStart) {
  Write-Step "Starting local Security Engine on loopback..."
  & $afwPy -m proxy.cli start --home $HomeDir
}

Write-Step "Installation complete."
Write-Host "  App dir : $InstallDir"
Write-Host "  Home dir: $HomeDir"
Write-Host "  CLI     : $afwExe"
Write-Host "  Status  : & `"$afwExe`" status --home `"$HomeDir`""
Write-Host "  Health  : & `"$afwExe`" health --home `"$HomeDir`""
Write-Host "  Note    : Installing AgentFirewall does NOT automatically wrap or enable agent plugins."
