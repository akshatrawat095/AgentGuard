$ErrorActionPreference = 'Stop'
# Run this script in a separate process to keep the temporary environment local.
if (-not $env:AGENTGUARD_SMOKE_CHILD) {
    $env:AGENTGUARD_SMOKE_CHILD = '1'
    try {
        powershell.exe -NoProfile -File $PSCommandPath
        if ($LASTEXITCODE) { throw 'VS Code smoke test failed' }
    } finally {
        Remove-Item Env:AGENTGUARD_SMOKE_CHILD
    }
    return
}
$root=Join-Path $env:TEMP ('AgentGuard IDE '+[guid]::NewGuid())
$ws=Join-Path $root 'workspace'
New-Item -ItemType Directory -Path $ws -Force | Out-Null
$env:AGENTGUARD_HOME=Join-Path $root 'data'
New-Item -ItemType Directory -Path $env:AGENTGUARD_HOME | Out-Null
$env:AGENTGUARD_IPC_ENDPOINT='\\.\pipe\agentguard-smoke-'+[guid]::NewGuid()
$bin=(Resolve-Path 'target/debug').Path
$env:PATH="$bin;$env:PATH"
$extension=(Resolve-Path 'extensions/vscode').Path
$profilePath=Join-Path $root 'profile'
$isolatedExtensions=Join-Path $root 'extensions'
[System.IO.File]::WriteAllText((Join-Path $ws 'example.txt'),"before`nmiddle`nunchanged`nfooter`n")
node "$extension\test\session.js" run "$bin\agentguard.exe" $ws
if($LASTEXITCODE){throw 'CLI failed'}
[System.IO.File]::WriteAllText((Join-Path $ws 'example.txt'),"agent`nmiddle`nunchanged`nmy own edit`n")
[System.IO.File]::WriteAllText((Join-Path $ws 'later.txt'),'extra')
& "$bin\agentguard.exe" preview 1 --workspace $ws --json
$env:AGENTGUARD_TEST_OUTPUT=Join-Path $root 'result.json'
code.cmd --disable-workspace-trust --user-data-dir "$profilePath" --extensions-dir "$isolatedExtensions" --disable-extensions --disable-updates --skip-welcome --skip-release-notes --extensionDevelopmentPath="$extension" --extensionTestsPath="$extension\test\host.js" "$ws"
for ($i = 0; $i -lt 90; $i++) {
    if (Test-Path -LiteralPath "$env:AGENTGUARD_TEST_OUTPUT.error") {
        throw (Get-Content -LiteralPath "$env:AGENTGUARD_TEST_OUTPUT.error" -Raw)
    }
    if (Test-Path -LiteralPath $env:AGENTGUARD_TEST_OUTPUT) {
        Get-Content -LiteralPath $env:AGENTGUARD_TEST_OUTPUT
        exit 0
    }
    Start-Sleep -Seconds 1
}
throw 'No VS Code test result'
