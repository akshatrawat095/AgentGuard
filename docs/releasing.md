# AgentGuard release checklist

The Release workflow builds GitHub assets on a version tag. Homebrew, WinGet and crates.io run independently after the GitHub release succeeds. Configure the channels before tagging if you want them to run automatically.

## One-time setup

For repeated local package checks of the same unpublished version, use a fresh Cargo target directory. Cargo can otherwise reuse an older copy of a workspace dependency. Run the following from the repository root in a dedicated PowerShell session.

```powershell
$env:CARGO_TARGET_DIR = Join-Path $PWD ("tmp/package-" + [guid]::NewGuid())
cargo package --workspace --exclude app-desktop --allow-dirty --locked -j 1
if ($LASTEXITCODE) { throw "Package verification failed" }
python scripts/check_packages.py (Join-Path $env:CARGO_TARGET_DIR "package")
```

This checks the working copy without uploading. Repeat from the final clean release commit without `--allow-dirty` before publishing.

Use [Actions secrets and variables](https://github.com/akshatrawat095/AgentGuard/settings/secrets/actions). Never commit credentials.

- **Homebrew**. Store a token as `HOMEBREW_TAP_TOKEN` with Contents read/write on `akshatrawat095/homebrew-tap`. The workflow updates the formula on the default branch. The tap's own CI tests the installation.
- **WinGet**. Wait for [the initial PR](https://github.com/microsoft/winget-pkgs/pull/506182) to merge. Keep the `akshatrawat095/winget-pkgs` fork. Set `WINGET_TOKEN` to a credential that can write the fork and open pull requests against `microsoft/winget-pkgs`. A classic GitHub PAT with `public_repo` grants this across public repos, so prefer a dedicated release account with an appropriate fork if you later generalize the script. Microsoft still validates every submission.
- **crates.io**. Publish the first release manually from a clean, tested checkout of the release tag using Cargo's local login. Start with `cargo publish --dry-run --workspace --exclude app-desktop --locked`. After reviewing the package contents and confirming release approval, use the same command without `--dry-run` for the public upload. Check all nine crates before enabling automation. If interrupted, check which versions are live before retrying.
- For each published crate, configure [Trusted Publishing](https://crates.io/docs/trusted-publishing) for owner `akshatrawat095`, repository `AgentGuard`, workflow `release.yml`, environment `crates-io`. Create that GitHub environment and restrict deployments to release tags. Set the Actions **variable** `CRATES_IO_ENABLED` to `true` for the **next** release. Revoke the bootstrap token after setup. No long-lived Cargo token goes into Actions.

## Release and retry

1. Update the workspace version and all exact internal dependency pins in `Cargo.toml`. Synchronize the desktop package, npm lockfile and Tauri version. Refresh `Cargo.lock` with `cargo update --workspace` and review the diff.
2. Run `python -B -m unittest discover -s scripts`, `cargo test --workspace --locked` and `cargo package --workspace --exclude app-desktop --locked`. Review the changelog and let CI pass.
3. Push the reviewed commit and a matching stable tag such as `v0.1.4`. Check each job in [Release](https://github.com/akshatrawat095/AgentGuard/actions/workflows/release.yml). Missing Homebrew or WinGet credentials produce a skip warning. Disabled crates.io publishing skips its job.
4. To retry a single channel, choose **Run workflow**, select the latest published **tag** containing this workflow, then select `homebrew`, `winget` or `crates`. This leaves GitHub release files untouched. The default `build` option only builds and attests artifacts. If the initial WinGet submission was pending, retry WinGet after it merges.

For a read-only preview from a checkout of the latest published tag, set `GITHUB_REF` to its full ref (for example `refs/tags/v0.1.4`) and run `python scripts/distribute.py homebrew` or `python scripts/distribute.py winget` with GitHub CLI authenticated. The scripts only write with `--apply`.
