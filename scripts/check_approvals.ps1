param([int]$OwnerId, [switch]$Toast)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$end = (Get-Date).AddSeconds(30)
$stage = if ($Toast) { 2 } else { 0 }
while ((Get-Date) -lt $end) {
    Start-Sleep -Milliseconds 500
    # Never click a different run's window, even if it has the same title.
    $child = Get-CimInstance Win32_Process -Filter "ParentProcessId=$OwnerId AND Name='agentguard-ui.exe'"
    if (!$child) { continue }
    $window = (Get-Process -Id $child.ProcessId).MainWindowHandle
    if ($window -eq 0) { continue }
    # WebView2 can replace accessibility nodes during a session switch. Retry
    # only the read, never an invocation that might already have succeeded.
    try {
        $root = [System.Windows.Automation.AutomationElement]::FromHandle($window)
        $all = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                             [System.Windows.Automation.Condition]::TrueCondition)
        $names = @($all | ForEach-Object { $_.Current.Name })
    } catch [System.Runtime.InteropServices.COMException], [System.Windows.Automation.ElementNotAvailableException] {
        $lastReadError = $_.Exception.Message
        continue
    }
    $text = $names -join ' '
    $hasPrompt = $text -match 'Block 403'
    if ($stage -eq 1 -and ($hasPrompt -or $text -match 'toast-test\.invalid')) {
        throw 'Prompt leaked across sessions'
    }
    if ($stage -eq 3) {
        if (!$hasPrompt -and $text -match 'Blocked 403') { exit 0 }
        $observed = "prompt=$hasPrompt, blocked=$($text -match 'Blocked 403'), paused=$($text -match 'Action Paused'), timeline=$($text -match 'HTTP Calls')"
        continue
    }
    if ($stage -ne 1 -and (!$hasPrompt -or $text -notmatch 'toast-test\.invalid')) { continue }
    $pattern = @('previous', 'Action Paused', 'Block 403')[$stage]
    foreach ($item in $all) {
        if ($item.Current.Name -match $pattern -and $item.Current.ControlType.ProgrammaticName -eq 'ControlType.Button') {
            $invoke = $item.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
            $invoke.Invoke()
            if ($Toast) { exit 0 }
            $stage++
            Start-Sleep -Milliseconds 550
            break
        }
    }
}
throw "Timed out at approval test stage $stage. $observed Last accessibility error $lastReadError"
