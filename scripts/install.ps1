param(
  [string]$InstallDir = "$env:LOCALAPPDATA\AgentGuard\bin",
  [string]$SourceDir = "",
  [string]$Repo = $(if ($env:AGENTGUARD_REPO) { $env:AGENTGUARD_REPO } else { "akshatrawat095/AgentGuard" })
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

if ([string]::IsNullOrWhiteSpace($SourceDir) -and -not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
  $RepoRelease = Join-Path (Split-Path -Parent $PSScriptRoot) "target\release"
  if (Test-Path (Join-Path $RepoRelease "agentguard.exe")) {
    $SourceDir = $RepoRelease
  }
}

if (-not [string]::IsNullOrWhiteSpace($SourceDir)) {
  Copy-Item -Force (Join-Path $SourceDir "agentguard.exe") (Join-Path $InstallDir "agentguard.exe")
  $UiExe = Join-Path $SourceDir "agentguard-ui.exe"
  if (Test-Path $UiExe) {
    Copy-Item -Force $UiExe (Join-Path $InstallDir "agentguard-ui.exe")
  }
} elseif (-not [string]::IsNullOrWhiteSpace($Repo)) {
  $Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64" -or $env:PROCESSOR_ARCHITEW6432 -eq "ARM64") { "aarch64" } else { "x86_64" }
  $Url = "https://github.com/$Repo/releases/latest/download/agentguard-windows-$Arch.zip"
  $TmpZip = Join-Path $env:TEMP "agentguard-$PID.zip"
  Write-Host "Downloading $Url ..."
  Invoke-WebRequest -Uri $Url -OutFile $TmpZip -UseBasicParsing
  Expand-Archive -Path $TmpZip -DestinationPath $InstallDir -Force
  Remove-Item -Force $TmpZip -ErrorAction SilentlyContinue
} else {
  throw "Pass -SourceDir <path> for local binaries or set -Repo <owner/repo> (or AGENTGUARD_REPO) to download a GitHub Release."
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$InstallDir*") {
  $NextPath = if ([string]::IsNullOrWhiteSpace($UserPath)) { $InstallDir } else { "$UserPath;$InstallDir" }
  [Environment]::SetEnvironmentVariable("Path", $NextPath, "User")
  Write-Host "Added $InstallDir to User PATH. Open a new terminal window to use 'agentguard'."
} else {
  Write-Host "$InstallDir is already on User PATH."
}

Write-Host "Installed binaries to $InstallDir"
