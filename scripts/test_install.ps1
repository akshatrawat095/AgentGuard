$ErrorActionPreference = 'Stop'
# Load only the pure helper. Never change the runner's persistent PATH.
$installer = Join-Path $PSScriptRoot 'install.ps1'
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installer, [ref]$null, [ref]$errors)
if ($errors) { throw $errors[0] }
$helper = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AgentGuardInstallPath'}, $true)
. ([scriptblock]::Create($helper.Extent.Text))

$bin = "$env:LOCALAPPDATA\AgentGuard\bin"
$cargo = "$env:USERPROFILE\.cargo\bin"
function Assert-PathOrder($InputPath, $Expected) {
  $actual = Get-AgentGuardInstallPath $InputPath $bin
  if ($actual -cne $Expected) { throw "Unexpected PATH $actual" }
  if ((Get-AgentGuardInstallPath $actual $bin) -cne $Expected) { throw 'Reinstall changed PATH' }
}
Assert-PathOrder '' $bin
Assert-PathOrder "$cargo;$bin" "$bin;$cargo"
Assert-PathOrder "$cargo;$bin\;$bin" "$bin;$cargo"
Assert-PathOrder "$cargo;$bin-old;;%SystemRoot%" "$bin;$cargo;$bin-old;;%SystemRoot%"
Assert-PathOrder '"%LOCALAPPDATA%\AgentGuard\bin";%USERPROFILE%\.cargo\bin' "$bin;%USERPROFILE%\.cargo\bin"
Write-Host 'Windows installer PATH checks passed'
