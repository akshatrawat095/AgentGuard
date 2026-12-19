"""Compare Cargo archives to the checkout, including internal dependency hashes."""

import argparse
import hashlib
from pathlib import Path
import tarfile
import tomllib


def manifest(folder):
    return tomllib.loads((folder / "Cargo.toml").read_text(encoding="utf-8"))


def check(folder, repo):
    workspace = manifest(repo)["workspace"]
    version = workspace["package"]["version"]
    packages = {}
    for member in workspace["members"]:
        source = repo / member
        package = manifest(source)["package"]
        if package.get("publish") is not False:
            packages[package["name"]] = source
    archives = {name: folder / f"{name}-{version}.crate" for name in packages}
    hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in archives.items()}
    generated = {"Cargo.toml", "Cargo.lock", ".cargo_vcs_info.json"}
    assets = {"Cargo.toml.orig", "README.md", "build.rs", "icon.ico",
              "agentguard.exe.manifest", "src/undici-shim.cjs"}
    files = dependencies = 0
    for name, source in packages.items():
        prefix = f"{name}-{version}/"
        with tarfile.open(archives[name]) as archive:
            seen = set()
            for item in archive:
                if not item.isfile() or not item.name.startswith(prefix) or item.name in seen:
                    raise ValueError(f"Unexpected archive entry {item.name}")
                seen.add(item.name)
                relative = item.name[len(prefix):]
                if relative in generated:
                    continue
                rust = relative.startswith(("src/", "tests/")) and relative.endswith(".rs")
                if (relative not in assets and not rust) or ".." in relative.split("/") or "\\" in relative:
                    raise ValueError(f"Review unexpected file {item.name}")
                original = source / relative.removesuffix(".orig")
                if archive.extractfile(item).read() != original.read_bytes():
                    raise ValueError(f"Stale packaged file {item.name}")
                files += 1
            for rust_file in (source / "src").rglob("*.rs"):
                if prefix + rust_file.relative_to(source).as_posix() not in seen:
                    raise ValueError(f"Missing source {rust_file}")
            lock = tomllib.loads(archive.extractfile(prefix + "Cargo.lock").read().decode())
            for dependency in lock["package"]:
                dep = dependency["name"]
                if dep in hashes and dep != name:
                    if dependency["version"] != version or dependency.get("checksum") != hashes[dep]:
                        raise ValueError(f"{name} has a stale reference to {dep}. Use a fresh Cargo target directory.")
                    dependencies += 1
    print(f"{len(packages)} archives, {files} files and {dependencies} internal dependency checksums match")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=Path("target/package"))
    check(parser.parse_args().folder, Path(__file__).resolve().parents[1])
