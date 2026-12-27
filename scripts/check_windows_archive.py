"""Validate both binaries from a Windows release archive before upload."""
import argparse
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import tomllib
import zipfile


def machine(path):
    with path.open("rb") as binary:
        if binary.read(2) != b"MZ":
            raise ValueError(f"{path.name} has no DOS header")
        binary.seek(60)
        binary.seek(struct.unpack("<I", binary.read(4))[0])
        if binary.read(4) != b"PE\0\0":
            raise ValueError(f"{path.name} has no PE signature")
        return struct.unpack("<H", binary.read(2))[0]


def check(archive, arch):
    expected = {"x86_64": 0x8664, "aarch64": 0xAA64}[arch]
    native = os.environ.get("PROCESSOR_ARCHITEW6432", platform.machine()).lower()
    if native not in {"x86_64": ("amd64", "x86_64"), "aarch64": ("arm64", "aarch64")}[arch]:
        raise RuntimeError(f"Expected a native {arch} runner, got {native}")
    root = Path(__file__).resolve().parents[1]
    version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    with tempfile.TemporaryDirectory(prefix="agentguard clean install ") as folder:
        dest = Path(folder)
        with zipfile.ZipFile(archive) as bundle:
            if sorted(bundle.namelist()) != ["agentguard-ui.exe", "agentguard.exe"]:
                raise ValueError("Unexpected archive contents")
            for member in bundle.namelist():
                path = Path(bundle.extract(member, dest))
                if machine(path) != expected:
                    raise ValueError(f"Wrong architecture for {member}")
        cli = dest / "agentguard.exe"
        env = dict(os.environ, AGENTGUARD_HOME=str(dest / "data"), DO_NOT_TRACK="1")
        actual = subprocess.check_output([cli, "--version"], env=env, cwd=dest, text=True, timeout=30)
        if actual.strip() != f"agentguard {version}":
            raise ValueError(f"Expected {version}, got {actual!r}")
        subprocess.run([sys.executable, root / "scripts/recovery_demo.py", cli],
                       check=True, env=env, cwd=dest, timeout=180)
        print(f"Verified {archive.name} on {native} with AgentGuard {version}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=("aarch64", "x86_64"))
    args = parser.parse_args()
    check(Path(f"dist-pkg/agentguard-windows-{args.arch}.zip"), args.arch)
