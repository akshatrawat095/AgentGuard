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

# Keep the installer self-contained for "irm ... | iex".
function Get-AgentGuardInstallPath([string]$CurrentPath, [string]$Bin) {
  if ([string]::IsNullOrEmpty($CurrentPath)) { return $Bin }
  $entries = @(foreach ($entry in $CurrentPath.Split(';')) {
    $expanded = [Environment]::ExpandEnvironmentVariables($entry.Trim().Trim('"'))
    if ($expanded.TrimEnd('\', '/') -ne $Bin.TrimEnd('\', '/')) { $entry }
  })
  return (@($Bin) + $entries) -join ';'
}

$InstallDir = (Get-Item -LiteralPath $InstallDir).FullName
$InstalledExe = Join-Path $InstallDir 'agentguard.exe'
if (!(Test-Path -LiteralPath $InstalledExe -PathType Leaf)) { throw "Missing $InstalledExe" }

$Previous = Get-Command agentguard -ErrorAction SilentlyContinue
if ($Previous -and $Previous.CommandType -eq 'Application' -and $Previous.Path -ne $InstalledExe) {
  Write-Warning "Another AgentGuard installation was first on PATH at $($Previous.Path). Keeping both copies."
}

# Preserve unexpanded variables and the registry value type on older PowerShell.
$UserKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
try {
  $UserPath = $UserKey.GetValue('Path', $null, 'DoNotExpandEnvironmentNames')
  $NextPath = Get-AgentGuardInstallPath $UserPath $InstallDir
  if ($UserPath -cne $NextPath) {
    if ($null -ne $UserPath -and $UserKey.GetValueKind('Path') -eq 'ExpandString') {
      $UserKey.SetValue('Path', $NextPath, 'ExpandString')
      Write-Host 'Sign out and back in if new terminals still use the previous PATH.'
    } else {
      [Environment]::SetEnvironmentVariable('Path', $NextPath, 'User')
    }
  }
} finally {
  $UserKey.Dispose()
}

foreach ($dir in ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';')) {
  if (!$dir) { continue }
  $candidate = [IO.Path]::Combine($dir.Trim().Trim('"'), 'agentguard.exe')
  if ([IO.File]::Exists($candidate)) {
    if ($candidate -ne $InstalledExe) {
      Write-Warning "System PATH may still select $candidate in new terminals. Run $InstalledExe directly."
    }
    break
  }
}
$env:Path = Get-AgentGuardInstallPath $env:Path $InstallDir
$Selected = Get-Command agentguard -ErrorAction SilentlyContinue
if (!$Selected -or $Selected.CommandType -ne 'Application' -or $Selected.Path -ne $InstalledExe) {
  Write-Warning "A different command takes precedence. Run $InstalledExe directly."
} else {
  Write-Host "Using $InstalledExe"
}
