# AgentGuard 0.1.4 local integration checklist

These checks require the 0.1.4 CLI. Run `agentguard --version` first. The editor integrations are separate source builds. Use disposable workspaces for tests that modify files.

See the [local test report](validation-0.1.4.md) for results, the live Codex example and open release checks.

## Reproduce the Windows checks

Build the desktop frontend first if starting with a clean checkout. Use the commands in the root README. Run the following from the repository root.

```powershell
cargo test --locked --workspace -j 2
cargo check --locked -p agentguard-cli --no-default-features
cargo build --locked -p agentguard-cli
node --test extensions/vscode/test/*.test.js
node extensions/vscode/test/budget.js target/debug/agentguard.exe
node extensions/vscode/test/exclusive.js target/debug/agentguard.exe
node extensions/vscode/test/cursor.js target/debug/agentguard.exe
powershell.exe -NoProfile -File extensions/vscode/test/smoke.ps1
python scripts/stress_local.py target/debug/agentguard.exe mask
python scripts/stress_local.py target/debug/agentguard.exe crash
python scripts/stress_local.py target/debug/agentguard.exe parallel
python scripts/stress_local.py target/debug/agentguard.exe cycles --count 20
python scripts/stress_local.py target/debug/agentguard.exe files --count 1000
```

The smoke test opens a disposable VS Code profile with its own local AgentGuard data directory. It exercises a supervised Node process, allowed and refused edit hooks, a blocked approval request, workspace history, text comparison and recovery. The extension applies a proposed edit to a generated test document and undoes it. The separate budget test uses a local server with synthetic usage figures. Neither test contacts a model provider.

To build a local extension package, run the following in `extensions/vscode` with the repository's `tmp` directory present.

```sh
npm exec --yes --package=@vscode/vsce@4.1.1 -- vsce package --no-dependencies --out ../../tmp/agentguard-local-0.1.4.vsix
```

See the [extension guide](../extensions/vscode/README.md) for the local CLI setting. Use a fresh test project for manual testing.

## Session policies

Run `agentguard run --policy path/to/policy.json -- claude` or select an absolute file in the extension's user settings. AgentGuard reads the selected file at launch. It never loads repository policies automatically.

```json
{
  "max_seconds": 900,
  "write_paths": ["src", "tests"],
  "max_reported_tokens": 20000,
  "estimated_cost": {
    "max_usd_micros": 100000,
    "usd_micros_per_million_tokens": 5000000
  }
}
```

All four fields are optional. Supply at least one. The rate in the example is illustrative. With a blended price of $5 per million tokens, $0.10 corresponds to 20,000 tokens. The smaller of the two token thresholds applies. Without a policy file, use `--max-seconds` and repeat `--write-path` for individual paths.

The timer starts when the child launches. Expiry stops the supervised process tree and returns 124. Every half second a configured usage limit checks recognized per-turn totals. Crossing the limit or losing access to the usage database stops the tree and returns 125. The extension's session report distinguishes unknown usage from a reported zero. Requests already in flight, missing or delayed usage, caching, different models and provider billing rules can make costs diverge substantially. Do not rely on this to guarantee a billing limit.

File scopes require compatible pre-tool hooks that inherit the session environment. Known file edits must target approved workspace paths. Unrecognized tools, shell actions and ambiguous destinations are refused by a scoped hook. Direct filesystem operations and unreported actions remain outside hook coverage. The policy is a shared local configuration, not centrally enforced access control.

## Stable release checks

The target is a stable 0.1.4 release. Keep these checks separate from tagging or publishing. The CI workflow can run on a validation branch without creating a release. Its matrix includes a hosted Apple Silicon Mac, Windows and Ubuntu. On each system the workflow builds the desktop frontend and binaries, then runs the release CLI through masking, crash recovery, concurrency and file recovery tests. A hosted run still requires pushing the source to GitHub.

The stress script only creates disposable workspaces. The crash check deliberately stops the supervisor it started, then invokes a second command to test recovery. It cannot reproduce a hardware power failure. For the larger local workload, omit `--count` on `cycles` and `files` to run 1,000 recoveries and verify 100,000 unique files. Allow time for disk writes and use a temporary filesystem with adequate space. On Linux, set `TMPDIR` to a disk-backed directory if /tmp is a small RAM disk.

Strict masking now takes exclusive workspace access. Commands that scan for orphaned recovery journals skip active sessions. All participants must use the same AgentGuard data directory and the updated executable. Older versions cannot recognize active journal locks.

To check a local Ollama server with an already installed model, run `python scripts/check_ollama.py target/debug/agentguard.exe gemma4:e2b`. This opt-in test expects an exact arithmetic answer and recorded token usage. It does not install models.

### Five-hour GitHub Actions checks

After approval to share the candidate publicly, push the reviewed commit to `sakura`. Include the workflow and `scripts/stress_local.py` in the first push. Documentation-only changes are ignored. This branch triggers CI without a release tag. The three stability jobs each build the standalone release CLI and run one five-hour session on a standard Windows, macOS or Ubuntu runner. Another qualifying push to this branch cancels the previous stability jobs.

Open **Actions → CI**, select the validation commit and inspect each **Five-hour stability** result. Check the ordinary platform jobs too. A successful stability job verifies the dummy mask during status calls, the restored environment file and the final heartbeat rewind. A skipped or interrupted check is incomplete. These three sessions do not establish 24-hour continuity.

### Overnight stability test

Run `python -u scripts/stress_local.py target/release/agentguard.exe soak` on a machine that will stay awake for 24 hours. For a short harness check add `--count 12` (seconds). One supervised child overwrites a small heartbeat file every minute. The harness checks that another CLI process can query status while the dummy secret stays masked. It verifies restoration and rewinds the heartbeat file after the session ends. A long monitoring gap fails the test. This exercises one long session with light activity.

## Manage a shared policy

Use an administrator-controlled folder outside the project. Give client accounts read access and restrict writes to administrators. The storage system must support file locks and atomic replacement. Validate against a representative workspace before activation.

```powershell
agentguard team-policy .\proposal.json --workspace E:\projects\example
agentguard team-policy .\proposal.json --workspace E:\projects\example --activate-in E:\managed\agentguard
$env:AGENTGUARD_TEAM_POLICY = 'E:\managed\agentguard\active.json'
```

Activation saves the current and proposed files under content hashes in `revisions`. To roll back, use the previous revision's JSON path as the input file with the same `--activate-in`. The next supervised launch reads the new policy. Existing sessions continue under their original limits. Keep the managed folder out of writable agent workspaces. This workflow relies on the host's file permissions.

## Reproduce the recovery and client checks

Run `python scripts/recovery_demo.py target/debug/agentguard.exe`. The demo creates a temporary workspace, removes a receipt and a row from an SQLite database inside a supervised Python process, previews the changes, then checks both recovered values. It also verifies that a dummy billing administration key stays out of the child environment.

The following checks contact real providers through your installed clients and may consume account credits. Run only the client you intend to test. The Claude command requests a $0.50 client budget. The Codex check uses the configured account. Both have a 150-second AgentGuard timeout.

```powershell
python scripts/check_live_clients.py target/debug/agentguard.exe codex --live
python scripts/check_live_clients.py target/debug/agentguard.exe claude --live
python scripts/check_live_clients.py target/debug/agentguard.exe codex --live --suggest-only
```

The direct test expects a one-function arithmetic fix in a disposable project. An exit code of zero alone cannot pass it. The separate suggestion check asks for an expression, applies it in the harness and checks three inputs. It does not exercise direct edits. The checker accepts a narrow Python syntax subset, so alternative implementations can require manual review.

The Codex harness ignores user configuration to avoid loading unrelated integrations. On a Windows machine already configured for the elevated Codex sandbox, preserve that choice with `python scripts/check_live_clients.py target/debug/agentguard.exe codex --live --windows-sandbox elevated`. This option applies only to the child process. The harness leaves the temporary client workspace and local session data in the operating system's temporary directory for review.

## Compare OpenAI API project charges

The optional [cost comparison](../scripts/reconcile_openai.py) queries the [OpenAI organization costs endpoint](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/usage/methods/costs) for one completed UTC day. Run it from a separate administrative shell with `OPENAI_ADMIN_KEY` provided by your secret manager. Keep credentials out of project files, terminal arguments and agent sessions.

```sh
python scripts/reconcile_openai.py proj_example 2026-12-01 250000
```

The last argument is the estimated total in microdollars ($0.25 here). The report subtracts this estimate from the provider's USD total. Use a dedicated API project to avoid unrelated charges. This comparison cannot attribute individual requests to agents, reconcile ChatGPT subscriptions or enforce billing limits. Missing records produce an error. No live billing requests run in CI.

## Feature acceptance

For overlapping work, add `--exclusive` to a run or set `"exclusive": true` in a policy. Each local 0.1.4 run holds a shared or exclusive file lock until exit. Exclusive mode refuses competing launches with the same canonical workspace root and AgentGuard data directory. Nested workspaces, other users, older versions, independent writers and editor recovery can still modify files.

Set `AGENTGUARD_TEAM_POLICY` to an absolute JSON file on a managed or shared drive to apply defaults across workspaces. Each launch reads the file again. An unavailable file blocks startup. Lower time and token ceilings win, either policy can require exclusive access, and requested write paths must be within the team's allowed paths. Users who control the launcher environment can opt out. There is no hosted administration service.

For Cursor, put the local binary first on the IDE's PATH and run `agentguard hook install --target cursor` in a disposable project. Existing hook files are preserved. To merge manually, append `{"command":"agentguard hook check --format cursor","failClosed":true}` to `hooks.preToolUse` in a version 1 `.cursor/hooks.json`. The standalone hook checks reported actions. Session-specific limits require inherited session settings. Test live compatibility before relying on it.

For JetBrains, see the [native preview plugin](../extensions/jetbrains/README.md). For billing statements, see the [extension guide](../extensions/vscode/README.md).

| Area | Available locally | Still to prove or implement |
|---|---|---|
| Launch and onboarding | Setup review, CLI detection, diagnostics, supervised terminal task | Verify each real provider and terminal combination |
| Session visibility | Task count, checkpoint history and activity report | Continuous external terminal monitoring |
| Recovery | Preview, one-file text reversal, three-way merge, stale-buffer checks and refusal on conflicts | Human edits inside the selected interval cannot be distinguished from agent edits. Full rewind still affects unrelated files |
| Verification | Cargo, Node test runner and Python unittest summaries with Git freshness checks | Other frameworks and natural-language completion claims |
| Permissions | CLI network policies, scoped hooks and optional VS Code decisions | Coverage for unsupported tools and real-client approval testing |
| Multiple agents | Workspace locks and checkpoint overlap review | Reliable per-author attribution and coordination across independent tools |
| Resource budgets | Runtime deadline, observed token limits, blended cost estimate, offline statements and OpenAI API project comparison | Live billing validation, session attribution and missing usage |
| Wider support | SQLite recovery, Cursor hook, JetBrains preview and versioned policy directory | Live IDE testing, additional database engines and remote enforcement |
| Distribution | Local CLI and VSIX builds | Verify a complete candidate on clean Windows, macOS and Linux installations. Review credentials, packaging and public documentation separately |

No release tag, registry upload, Marketplace publication or package manager update is part of this checklist.
