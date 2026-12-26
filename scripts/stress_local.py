"""Local-only CLI reliability checks, each with disposable workspaces and data."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import closing


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def run(binary, case, count):
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="ag-check-") as work:
        root = Path(work)
        ws = root / "ws"
        ws.mkdir()

        def options():
            endpoint = (r"\\.\pipe\ag-" if os.name == "nt" else str(root / "s")) + uuid.uuid4().hex[:12]
            return dict(cwd=ws, env=dict(os.environ, AGENTGUARD_HOME=str(root / "data"),
                        AGENTGUARD_IPC_ENDPOINT=endpoint, TOKIO_WORKER_THREADS="2"))

        def cli(*args):
            return subprocess.check_output([binary, *args], timeout=1200 if case == "files" else 300, **options())

        if case in ("mask", "crash", "parallel"):
            secret = ws / ".env"
            original = b"OPENAI_API_KEY=sk-test-abcdefghijklmnopqrstuvwxyz0123456789\r\n# note\n# end"
            strict = case != "parallel"
            if strict:
                secret.write_bytes(original)
            ready = root / "ready"
            ready.mkdir()
            child = root / "wait.py"
            child.write_text("""from pathlib import Path
import sys, time
root = Path(__file__).parent
(root / 'ready' / sys.argv[1]).touch()
until = time.monotonic() + 60
while not (root / 'finish').exists() and time.monotonic() < until:
    time.sleep(.05)
""")
            children = []
            try:
                for n in range(count):
                    cmd = [binary, "run", "--no-ui", "--max-seconds", "75"]
                    if strict:
                        cmd.append("--strict-env-mask")
                    children.append(subprocess.Popen([*cmd, "--", sys.executable, str(child), str(n)],
                                    stdout=subprocess.DEVNULL, **options()))
                    if n == 0:
                        until = time.monotonic() + 30
                        while not (ready / "0").exists() and time.monotonic() < until:
                            require(children[0].poll() is None, "First session failed")
                            time.sleep(.1)
                deadline = time.monotonic() + 30
                while len(list(ready.iterdir())) < count and time.monotonic() < deadline:
                    require(all(p.poll() is None for p in children), "Session exited before barrier")
                    time.sleep(.1)
                require(len(list(ready.iterdir())) == count, "Session startup timed out")
                if strict:
                    require(secret.read_bytes() != original, "Fixture was never masked")
                    if case == "crash":
                        children[0].kill()
                        children[0].wait(timeout=10)
                    cli("status")
                    require((secret.read_bytes() == original) == (case == "crash"),
                            "Unexpected mask state after second CLI invocation")
                else:
                    require(len(json.loads(cli("preview", "--json"))) == count, "Missing concurrent checkpoint")
            finally:
                (root / "finish").touch()
                codes = [p.wait(timeout=30) for p in children]
            if case != "crash":
                require(not any(codes), "Session failed")
            if strict:
                require(secret.read_bytes() == original, "Original environment file not recovered")
        elif case == "move":
            old = ws / "before"
            new = ws / "after"
            old.mkdir()
            for i in range(300):
                (old / str(i)).write_text(str(i))
            cli("run", "--no-ui", "--", sys.executable, "-c",
                "from pathlib import Path; Path('before').rename('after')")
            checkpoints = json.loads(cli("preview", "--json"))
            require(len(checkpoints) >= 2, "Directory move did not create a checkpoint")
            ids = sorted(cp["id"] for cp in checkpoints)
            for target, wanted, other in [(ids[0], old, new), (ids[-1], new, old)]:
                cli("rewind", str(target))
                require(not other.exists() or not any(other.iterdir()), "Stale directory contents")
                for i in range(300):
                    require((wanted / str(i)).read_text() == str(i), f"Lost moved file {i}")
        elif case == "soak":
            # Keep a single supervisor alive. Overwrite one small file per minute
            # so storage stays bounded even when the session runs overnight.
            secret = ws / ".env"
            original = b"OPENAI_API_KEY=sk-test-abcdefghijklmnopqrstuvwxyz0123456789\n"
            secret.write_bytes(original)
            heartbeat = ws / "heartbeat.txt"
            heartbeat.write_text("baseline")
            child = root / "heartbeat.py"
            child.write_text("""from pathlib import Path
import sys, time
end = time.monotonic() + int(sys.argv[1])
tick = 0
while True:
    tick += 1
    Path('heartbeat.txt').write_text(str(tick))
    remaining = end - time.monotonic()
    if remaining <= 0:
        break
    time.sleep(min(60, remaining))
""")
            command = [binary, "run", "--no-ui", "--strict-env-mask",
                       "--", sys.executable, str(child), str(count)]
            with subprocess.Popen(command, **options()) as process:
                last = started
                checks = 0
                try:
                    while process.poll() is None:
                        try:
                            process.wait(timeout=min(60, max(1, count / 3)))
                        except subprocess.TimeoutExpired:
                            require(time.monotonic() - last < 180, "Monitoring interrupted")
                            require(time.monotonic() - started < count + 180, "Session timeout")
                            cli("status")
                            if process.poll() is None and time.monotonic() - started < count:
                                require(secret.read_bytes() != original, "Mask lost during soak")
                                checks += 1
                                if checks == 1 or checks % 60 == 0:
                                    print(f"Live mask checks: {checks}", flush=True)
                            last = time.monotonic()
                    require(process.returncode == 0, "Supervised session failed")
                finally:
                    if process.poll() is None:
                        process.kill()
            require(checks and time.monotonic() - started >= count, "Incomplete soak")
            require(int(heartbeat.read_text()) >= max(2, count // 60), "Missing heartbeat")
            require(secret.read_bytes() == original, "Mask not restored")
            cli("rewind", "1")
            require(heartbeat.read_text() == "baseline", "Heartbeat rollback failed")
        elif case == "cycles":
            receipt = ws / "receipt.txt"
            receipt.write_bytes(b"original")
            with closing(sqlite3.connect(ws / "orders.sqlite")) as db:
                db.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY)")
                db.execute("INSERT INTO orders VALUES(17)")
                db.commit()
                cli("run", "--no-ui", "--", sys.executable, "-V")
                for cycle in range(count):
                    receipt.unlink()
                    db.execute("DELETE FROM orders")
                    db.commit()
                    cli("rewind", "1")
                    require(receipt.read_bytes() == b"original" and
                            db.execute("SELECT * FROM orders").fetchall() == [(17,)],
                            f"Incorrect recovery on cycle {cycle + 1}")
        else:
            for i in range(count):
                folder = ws / str(i // 500)
                if i % 500 == 0:
                    folder.mkdir()
                (folder / f"{i}.txt").write_text(f"file {i}\n")
            stamp = time.monotonic()
            cli("run", "--no-ui", "--", sys.executable, "-V")
            print(f"Supervised startup and exit {time.monotonic() - stamp:.2f}s")
            missing = []
            for i in (0, count // 2, count - 1):
                relative = f"{i // 500}/{i}.txt"
                missing.append(relative)
                (ws / relative).unlink()
            edits = []
            if count >= 256:
                for i in (1, count // 3, count - 2):
                    relative = f"{i // 500}/{i}.txt"
                    edits.append(relative)
                    (ws / relative).write_text(f"edit {i}\n")
            stamp = time.monotonic()
            plan = json.loads(cli("preview", "1", "--json"))
            require(plan["recreate"] == sorted(missing), "Incomplete missing-file preview")
            require(plan["replace"] == sorted(edits), "Incorrect same-length edit preview")
            require(not plan["remove"], "Unexpected removal in preview")
            print(f"Preview {time.monotonic() - stamp:.2f}s")
            stamp = time.monotonic()
            cli("rewind", "1")
            print(f"Rewind {time.monotonic() - stamp:.2f}s")
            for i in range(count):
                require((ws / str(i // 500) / f"{i}.txt").read_text() == f"file {i}\n", f"Mismatch at {i}")
    print(f"{case} passed, count={count}, elapsed={time.monotonic() - started:.2f}s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("case", choices=["mask", "crash", "parallel", "cycles", "files", "soak", "move"])
    parser.add_argument("--count", type=int, help="Iterations, files or seconds for soak")
    args = parser.parse_args()
    count = args.count if args.count is not None else {"parallel": 10, "cycles": 1000, "files": 100000, "soak": 86400}.get(args.case, 1)
    if count < 1 or (args.case in ("mask", "crash") and count != 1) or (args.case == "files" and count < 3):
        parser.error("Invalid count for this check")
    run(args.binary.resolve(strict=True), args.case, count)
