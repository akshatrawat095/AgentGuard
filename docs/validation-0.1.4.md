# AgentGuard 0.1.4 local validation

December 15–18, 2026 · Windows and Ubuntu under WSL · unpublished working copy

## A live Codex change and rewind

The test started in a new directory with one Python file. A customer buying three units at 120 cents with five cents of shipping should pay 365 cents. The original code returned 128. We supplied the code and the intended calculation in the prompt and asked Codex to edit only this file.

```diff
 def total(cents, quantity, shipping):
-    return cents + quantity + shipping
+    return cents * quantity + shipping
```

The initial attempts exited successfully but left the original line unchanged. The independent test caught that failure. A separate suggestion-only run produced a correct expression that the test harness applied. That run was excluded from the direct-edit result.

The successful direct run used the existing Windows sandbox mode while leaving unrelated user configuration unloaded. The client changed the file itself. A separate Python process checked three inputs after the client exited.

| Unit cents | Quantity | Shipping | Expected cents | Actual cents |
| ---: | ---: | ---: | ---: | ---: |
| 120 | 3 | 5 | 365 | 365 |
| 0 | 4 | 20 | 20 | 20 |
| 99 | 1 | 0 | 99 | 99 |

AgentGuard recorded 16 HTTP calls, four turns, four checkpoints and 39,122 reported tokens. This usage observation cannot establish a bill. The history contained a session start, two pre-tool checkpoints and a session end. The preview for checkpoint 1 listed only `billing.py` for replacement. Rewind created safety checkpoint 5 and restored the original formula. All of these operations used the disposable directory.

Claude Code reached the provider and stopped with a credit balance error. No successful Claude edit was observed.

## Local checks

| Check | Observed result |
| --- | --- |
| Windows Rust workspace | 48 tests passed |
| Ubuntu under WSL | 47 tests passed with the desktop and default features excluded |
| VS Code companion | 16 Node tests passed. The isolated editor test covered comparison, recovery, Undo and activity. |
| Python automation and billing | Seven tests passed with simulated release and cost data |
| Recovery demo | Windows and Linux both restored the removed receipt and SQLite invoice. Preview preserved the changed state. |
| Policy administration | Invalid updates left the active policy intact. A previous revision could be restored. A second launch was refused during exclusive access and succeeded afterward. |
| Hooks and credentials | Scoped edit checks accepted the selected file and refused an unrelated file. The launcher withheld a dummy administrator key from a real child process. |
| Usage limit | Local test server reported 25 tokens in one response. The configured threshold was 20. The session stopped with exit code 125. |
| Release workflows | Local actionlint and distribution tests passed. No workflow was dispatched. |
| Desktop frontend | TypeScript and Vite production build passed in a separate output folder. |
| Cargo packages | All nine packages compiled in a fresh target directory. The archive checker matched 42 source and support files and 21 dependency checksums. |

Earlier Cargo runs reused stale dependencies for the same unpublished version. The archive checker rejected those artifacts. After the December 17 snapshot changes, all nine archives in `tmp/dec17-checked/package` matched the working copy. Use a fresh build and target directory for the final clean commit.

## Reliability and security follow-up

The December 17 rerun passed 48 Windows Rust tests and 47 Linux headless Rust tests. The earlier client and editor results describe the builds tested on December 15.

| Check | Evidence and limits |
| --- | --- |
| Strict masking | A second CLI command originally restored a live session's dummy secret. The fix holds a session lock through restoration and requires exclusive workspace access for strict masking. Windows and Linux passed the active-session and forced supervisor termination tests, including mixed line endings. |
| Concurrency | Ten supervised processes reached the same barrier and exited successfully on both platforms. They shared one project and used distinct IPC endpoints. |
| SQLite and receipt recovery | The Linux test restored a deleted file and database row 1,000 times with the database connection open. The Windows run completed 20 cycles. |
| Initial snapshot | On a Windows debug build with 1,000 unique small files, one startup and exit measurement fell from 17.86 seconds to 7.38 seconds after overlapping writes. Both runs checked every file after rewind. These are individual observations, not a throughput guarantee. |
| Dependencies | Offline OSV scans covered Cargo.lock and the desktop npm lockfile. The initial scan identified RUSTSEC-2026-0459. Updating rusqlite to 0.41.1 and libsqlite3-sys to 0.39.1 cleared that finding. The remaining advisory concerned the maintenance status of chrono 0.4.45. It remains in the lockfile through serde_with. Cargo found no active reverse dependencies with all workspace features and targets selected. |

The forced supervisor shutdown test does not simulate sudden loss of power. The tests have not demonstrated continuous operation for 24–72 hours. A Mac build and real editor checks remain necessary for platform-specific compatibility claims. The local workflow definition includes a hosted Mac job. It has not been pushed or dispatched.

### December 17 recovery retest

The revised debug builds detected three deleted files and three same-length edits in preview and restored the original contents. The test verified every file. Times below are individual observations. The Windows run shared the machine with a larger stress test.

| System | Files | Supervised startup and exit | Preview | Rewind |
| --- | ---: | ---: | ---: | ---: |
| Windows | 1,000 | 17.70 s | 0.93 s | 1.37 s |
| Ubuntu under WSL | 1,000 | 2.27 s | 0.02 s | 0.11 s |
| Ubuntu under WSL | 10,000 | 22.77 s | 0.15 s | 0.48 s |
| Ubuntu under WSL | 100,000 | 282.19 s | 5.02 s | 27.08 s |

The 100,000-file Linux test took 333.84 seconds including fixture creation, verification and cleanup. A separate Windows run with the earlier `stable-final-snapshot` debug build reached the 20-minute limit for rewind without a verified result. The next section covers the Windows release build retest.

The Windows package also passed the receipt and SQLite recovery demo, 20 repeated recovery cycles, active secret masking and recovery after forced supervisor termination.

## December 18 Windows release checks

Both optimized Windows binaries passed the 100,000-file test. Preview identified all three missing files and three same-length edits. The harness read back every file after rewind. The standalone test ran alongside compilation. The workspace test used the release workflow's build configuration after compilation finished. The timings come from individual runs under different loads.

| Phase | Workspace release | Standalone CLI release |
| --- | ---: | ---: |
| Supervised startup and exit | 335.95 s | 390.61 s |
| Preview | 20.46 s | 38.18 s |
| Rewind | 33.56 s | 79.31 s |
| Full test including setup, verification and cleanup | 537.65 s | 833.83 s |

- The fresh Windows release target passed 48 Rust tests. The desktop frontend and both workspace executables built successfully. All 16 VS Code unit tests and seven Python tests passed. The workspace has outstanding Rust formatting differences.
- The optimized CLI passed the offline recovery demo, 1,000 file and SQLite recovery cycles, active masking, forced termination recovery, ten concurrent processes, exclusive access and a local token budget check.
- Android Studio build AI-262.9437.185.2621.16467767 loaded the plugin action in a temporary headless profile. The history, preview and invalid-input tests passed inside the IDE. The initial harness used a separate class loader that could not access the package-private preview class. The successful run loaded the test alongside the plugin. The Cursor hook tests passed without the Cursor application.
- An offline OSV comparison of 534 Cargo and 164 npm entries returned one [chrono maintenance advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543.html). Cargo showed no active reverse dependencies for chrono with all workspace features and targets selected. A pattern check for selected credentials found no matches across 128 project files. These checks have limited coverage.
- Sampled the 23.5-second README recording, checked local documentation links and clarified the workload behind the displayed recovery time.
- A 12-second harness check passed. The 24-hour session started December 18 at 15:05 IST. A pass requires the final mask restoration and heartbeat rewind checks.
- The local Ollama model-list request timed out. Automatic approval review blocked a retry with a longer readiness wait. Claude and Gemini were excluded from this run.

## Release decision

Keep this build local until its remaining risks are accepted or tested. No native macOS session, Cursor UI, JetBrains UI or real billing administrator request was exercised here. Hook checks rely on reported actions. Team policy distribution depends on managed storage permissions. The code review covered the changed controls and package contents. An independent security audit remains outstanding.

The [local checklist](local-0.1.4.md) contains commands to reproduce these checks. The [release checklist](releasing.md) covers registry credentials and package manager setup separately.
