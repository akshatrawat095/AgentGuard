"""Distribute the latest stable GitHub release. Writes require --apply."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib
from urllib.parse import quote

OWNER = "akshatrawat095"
PROJECT = f"{OWNER}/AgentGuard"
TAP = f"{OWNER}/homebrew-tap"
UPSTREAM = "microsoft/winget-pkgs"
FORK = f"{OWNER}/winget-pkgs"
PACKAGE = "AkshatRawat.AgentGuard"
ROOT = "manifests/a/AkshatRawat/AgentGuard"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"


def api(repo, path, method="GET", **data):
    args = ["gh", "api", f"repos/{repo}/{path}", "--method", method]
    if data:
        args += ["--input", "-"]
    return json.loads(subprocess.check_output(
        args, input=json.dumps(data).encode() if data else None
    ))


def read_file(repo, path):
    file = api(repo, "contents/" + path)
    return file["sha"], base64.b64decode(file["content"]).decode("utf-8-sig")


def once(pattern, replacement, text):
    result, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"Expected one match for {pattern}, got {count}")
    return result


def version_key(value):
    return tuple(map(int, value.split(".")))


def checksum(assets, name):
    digest = assets.get(name, "")
    if not digest or not re.fullmatch("sha256:[a-f0-9]{64}", digest):
        raise ValueError(f"Missing or invalid release digest for {name}")
    return digest.split(":")[1]


def formula(text, version, assets):
    old, = re.findall(r'^  version "(' + VERSION + ')"$', text, re.M)
    if version_key(old) > version_key(version):
        raise ValueError("Refusing to downgrade Homebrew")
    updated = text.replace(f'version "{old}"', f'version "{version}"')
    for name in ("agentguard-macos-aarch64.tar.gz", "agentguard-cli-linux-x86_64.tar.gz"):
        pattern = r'(/' + re.escape(name) + r'"\s+sha256 ")[0-9a-f]{64}"'
        updated = once(pattern, r'\g<1>' + checksum(assets, name) + '"', updated)
    return updated


def homebrew(version, assets, date, apply):
    path = "Formula/agentguard.rb"
    sha, original = read_file(TAP, path)
    updated = formula(original, version, assets)
    if original == updated:
        print("Homebrew already current")
        return
    print(f"Update {TAP}/{path} to {version}")
    if apply:
        api(TAP, "contents/" + path, "PUT", sha=sha,
            message=f"Update AgentGuard to {version}",
            content=base64.b64encode(updated.encode()).decode())


def manifest(text, old, version, assets, date):
    text = once(r"^PackageVersion: " + re.escape(old) + r"\r?$",
                "PackageVersion: " + version, text)
    text = text.replace(f"/v{old}/", f"/v{version}/").replace(
        f"/releases/tag/v{old}", f"/releases/tag/v{version}")
    if "ManifestType: installer" in text:
        text = once(r"^ReleaseDate: .*$", "ReleaseDate: " + date, text)
        for arch, suffix in (("x64", "x86_64"), ("arm64", "aarch64")):
            name = f"agentguard-windows-{suffix}.zip"
            url = f"https://github.com/{PROJECT}/releases/download/v{version}/{name}"
            pattern = (r"(- Architecture: " + arch + r"\s+InstallerUrl: " +
                       re.escape(url) + r"\s+InstallerSha256: )[A-Fa-f0-9]{64}")
            text = once(pattern, r"\g<1>" + checksum(assets, name).upper(), text)
    return text


def winget(version, assets, date, apply):
    if not api(UPSTREAM, "pulls/506182")["merged"]:
        raise SystemExit("Initial WinGet PR #506182 has not merged. Retry after approval.")
    entries = api(UPSTREAM, "contents/" + ROOT)
    old = max((item["name"] for item in entries if re.fullmatch(VERSION, item["name"])),
              key=version_key)
    if version_key(old) >= version_key(version):
        print("WinGet already current or newer")
        return
    branch = "agentguard-" + version
    head = OWNER + ":" + branch
    if api(UPSTREAM, "pulls?state=open&head=" + quote(head)):
        print("WinGet PR already open")
        return
    tree = []
    for suffix in ("installer.yaml", "locale.en-US.yaml", "yaml"):
        name = PACKAGE + "." + suffix
        _, source = read_file(UPSTREAM, f"{ROOT}/{old}/{name}")
        updated = manifest(source, old, version, assets, date)
        tree.append(dict(path=f"{ROOT}/{version}/{name}", mode="100644",
                         type="blob", content=updated))
    print(f"Submit {PACKAGE} {version} from {head}")
    if not apply:
        return
    title = f"New version: {PACKAGE} version {version}"
    refs = api(FORK, "git/matching-refs/heads/" + branch)
    if any(item["ref"] == "refs/heads/" + branch for item in refs):
        # Resume a run interrupted after creating the branch. Never force-push.
        diff = api(UPSTREAM, "compare/master..." + head)
        if {f["filename"] for f in diff["files"]} != {f["path"] for f in tree}:
            raise ValueError("Existing branch has unexpected changes")
        for file in tree:
            _, content = read_file(FORK, file["path"] + "?ref=" + branch)
            if content != file["content"]:
                raise ValueError("Existing manifest differs from this release")
    else:
        base = api(UPSTREAM, "commits/master")
        new_tree = api(FORK, "git/trees", "POST", tree=tree,
                       base_tree=base["commit"]["tree"]["sha"])
        commit = api(FORK, "git/commits", "POST", message=title,
                     tree=new_tree["sha"], parents=[base["sha"]])
        api(FORK, "git/refs", "POST", ref="refs/heads/" + branch, sha=commit["sha"])
    pr = api(UPSTREAM, "pulls", "POST", title=title, base="master", head=head,
             body=f"Release: https://github.com/{PROJECT}/releases/tag/v{version}")
    print(pr["html_url"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("channel", choices=["homebrew", "winget", "crates"])
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    tag = "v" + version
    if not re.fullmatch(VERSION, version) or os.environ.get("GITHUB_REF") != "refs/tags/" + tag:
        raise SystemExit("Select a stable release tag matching Cargo.toml")
    release = api(PROJECT, "releases/latest")
    if release["tag_name"] != tag:
        raise SystemExit("Selected tag is not the latest stable GitHub release")
    if args.channel == "crates":
        return
    assets = {a["name"]: a.get("digest") for a in release["assets"]}
    update = homebrew if args.channel == "homebrew" else winget
    update(version, assets, release["published_at"][:10], args.apply)


if __name__ == "__main__":
    main()
