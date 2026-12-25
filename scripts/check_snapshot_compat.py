"""Check large-workspace recovery and safe downgrade behavior using two local CLI builds."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid


def check(new, old):
    with tempfile.TemporaryDirectory(prefix="ag-compat-") as tmp:
        root = Path(tmp)
        ws = root / "workspace"
        ws.mkdir()
        endpoint = (r"\\.\pipe\ag-" + uuid.uuid4().hex if os.name == "nt" else str(root / "sock"))
        env = dict(os.environ, AGENTGUARD_HOME=str(root / "data"), AGENTGUARD_IPC_ENDPOINT=endpoint)

        def cli(binary, *args, reject=False):
            result = subprocess.run([binary, *args], cwd=ws, env=env, timeout=90,
                                    capture_output=True, text=True)
            if reject != (result.returncode != 0):
                raise RuntimeError(f"Unexpected result from {args}: {result.stderr}")
            return result.stdout

        def checkpoint(binary):
            cli(binary, "run", "--no-ui", "--", sys.executable, "-V")
            return str(max(cp["id"] for cp in json.loads(cli(new, "preview", "--json"))))

        def require(condition, message):
            if not condition:
                raise RuntimeError(message)

        for i in range(520):
            (ws / f"{i}.txt").write_text(f"old {i}")
        path = ws / "300.txt"
        legacy = checkpoint(old)
        path.write_text("new 300")
        cli(new, "rewind", legacy)
        require(path.read_text() == "old 300", "Legacy restore failed")
        packed = checkpoint(new)
        path.write_text("new 300")
        extra = ws / "extra.txt"
        extra.write_text("keep me")
        cli(old, "rewind", packed, reject=True)
        require(path.read_text() == "new 300" and extra.exists(), "Downgrade changed files")
        plan = json.loads(cli(new, "preview", packed, "--json"))
        require(plan["replace"] == ["300.txt"] and plan["remove"] == ["extra.txt"], "Incorrect preview")
        cli(new, "rewind", packed)
        require(path.read_text() == "old 300" and not extra.exists(), "Packed restore failed")
        safety = max(cp["id"] for cp in json.loads(cli(new, "preview", "--json")))
        cli(new, "rewind", str(safety))
        require(path.read_text() == "new 300" and extra.read_text() == "keep me", "Safety restore failed")
        print("Legacy, downgrade refusal, packed preview, rewind and safety restore passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("legacy", type=Path)
    args = parser.parse_args()
    check(args.candidate.resolve(strict=True), args.legacy.resolve(strict=True))
