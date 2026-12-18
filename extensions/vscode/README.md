# AgentGuard for VS Code

Local development build for AgentGuard 0.1.4. This extension uses the CLI installed on the machine where your workspace runs. It does not bundle the CLI.

## Start a session

1. Build the CLI from the repository root with `cargo build --locked -p agentguard-cli`.
2. Set **AgentGuard Local: Executable** in VS Code User Settings to the absolute path of `target/debug/agentguard` (`agentguard.exe` on Windows). An empty setting searches PATH.
3. Open a trusted folder. In Explorer, expand **AgentGuard · Checkpoints**.
4. Select **AgentGuard: Review Setup** to check your agent choices and settings. Select the play button to launch an installed Claude Code, Codex or Gemini CLI. By default approvals appear in the task terminal, with sandboxing and on-disk environment masking off.
5. Click a checkpoint for a read-only rewind preview. Choose **AgentGuard: Compare Checkpoint File** for a side-by-side comparison of a modified UTF-8 text file. The checkpoint side is limited to 1 MiB and excludes databases and .env files.

Only the selected process is supervised. Starting a task leaves other editor extensions, terminals and unrelated agents outside that session. The status bar counts running CLI tasks launched through this window. A second launch into the same folder prompts for confirmation. Other processes can still edit those files.

## Check the result

**AgentGuard: Review Sessions and Overlaps** summarizes up to six recent sessions in this workspace. It flags paths changed between checkpoints of overlapping sessions. This is evidence of shared changes, not proof of authorship. Token counts include only recognized provider totals. The panel never estimates a bill from missing data.

**AgentGuard: Verify Workspace or Review Last Run** runs the selected Cargo, Node.js or Python unittest suite after confirmation. This runs project code outside the supervisor. Results come from test summaries and exit status. The most recent result for each runner is stored in VS Code workspace state. On review, the extension compares local Git file hashes to detect later changes. The scan covers tracked and non-ignored untracked files, excludes editor buffers, and reports unknown freshness on unsupported inputs, including links, individual files over 32 MiB or scans over 256 MiB. Test output can be incomplete or misleading. Inspect the actual tests for important decisions.

Use **AgentGuard: Run Build or Test Task** to select an existing VS Code build or test task in the workspace. It runs directly through VS Code, outside AgentGuard. Review the task first. The **AgentGuard · Task results** output records the task, time, duration and process exit code when available. A successful exit alone cannot establish which tests ran.

The history view shows up to 100 checkpoints per workspace. Refresh manually for sessions launched elsewhere. During a supervised task the visible panel refreshes every ten seconds.

A preview describes disk changes at scan time. The editor side of a diff may also show unsaved edits.

## Compare charges

Use **AgentGuard: Review Sessions and Overlaps** to copy the full ID of a recent completed session. If you can attribute actual provider charges to that session, prepare a local JSON file with one entry per session. Amounts use millionths of a US dollar.

```json
[{"session_id":"replace-with-full-session-id","provider":"example","billed_usd_micros":125000,"billed_tokens":2400}]
```

Select **AgentGuard: Compare Local Billing Statement**. The report shows the supplied total and the difference between billed and observed tokens. It rejects duplicate, active and unmatched sessions. It cannot verify provider invoices or split account-wide charges between users. Never put provider keys in this file.

## Reverse one interval

1. Save pending edits and stop any agents writing to the file.
2. Choose **AgentGuard: Reverse Edits Between Checkpoints**. Pick a start and a later checkpoint from one session, then select an existing modified text file.
3. Review the proposed diff. The command reverses the entire interval, including human edits made during that interval. For later edits, it runs Git's three-way merge on short-lived local file copies. Overlapping changes stop the operation.
4. Choose **Apply reviewed edit** to put the proposal into the editor. A changed or unsaved buffer blocks the edit. VS Code Undo can reverse it. Auto Save may persist changes. The extension does not run a full workspace rewind.

## Optional controls

Set these in User Settings. New sessions use the updated values.

- `agentguardLocal.editorApprovals` sends approval prompts to VS Code over a session-specific loopback connection. The prompt shows method, host and detected secret count. Only an explicit **Allow once** grants a request. Dismissal blocks it. A timeout or disconnect blocks remaining prompts until the session restarts.
- `agentguardLocal.sandbox` requests platform sandboxing.
- `agentguardLocal.maxSeconds` stops a session after a set number of seconds. Zero disables the timer.
- `agentguardLocal.policyFile` selects an absolute path to a reviewed JSON policy. Set the timer in that file instead of using both settings. Edit restrictions apply only to clients with a compatible hook already installed. A direct write or an unreported tool is outside that coverage.

## Test locally

Run `node --test test/*.test.js` in this directory. On Windows, run `./extensions/vscode/test/smoke.ps1` from the repository root after building the CLI. It launches an isolated VS Code test profile using only a generated sample project. The trust prompt is disabled only in that disposable test profile. No extension is installed in your normal profile.
