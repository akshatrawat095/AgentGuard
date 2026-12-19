"""Exercise the installed CLI in a new, disposable workspace with no provider calls."""

import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from contextlib import closing


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(binary):
    with tempfile.TemporaryDirectory(prefix="ag-recovery-") as temp:
        root = Path(temp)
        ws = root / "workspace"
        ws.mkdir()
        env = dict(os.environ, AGENTGUARD_HOME=str(root / "data"),
                   AGENTGUARD_IPC_ENDPOINT=(r"\\.\pipe\ag-" + uuid.uuid4().hex
                                            if os.name == "nt" else str(root / "ipc.sock")))
        def cli(*args):
            result = subprocess.run([binary, *args], cwd=ws, env=env, text=True,
                                    timeout=45, check=True, capture_output=True)
            return result.stdout.strip()

        db = ws / "orders.sqlite"
        receipt = ws / "receipt.txt"
        receipt.write_bytes(b"Invoice 17: 4200 cents")
        with closing(sqlite3.connect(db)) as con:
            con.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, cents INTEGER)")
            con.execute("INSERT INTO orders VALUES (17,4200)")
            con.commit()

        def state():
            with closing(sqlite3.connect(db)) as con:
                rows = con.execute("SELECT * FROM orders").fetchall()
            return receipt.exists(), rows

        print(cli("--version"))
        baseline = state()
        print("Before the run", baseline)
        # Only this script's disposable fixture is changed.
        child = root / "edit.py"
        child.write_text("""from pathlib import Path
import sqlite3
import os
assert 'OPENAI_ADMIN_KEY' not in os.environ
with sqlite3.connect('orders.sqlite') as con:
    con.execute('DELETE FROM orders WHERE id=17')
Path('receipt.txt').unlink()
""")
        env["OPENAI_ADMIN_KEY"] = "dummy-parent-only"
        cli("run", "--no-ui", "--exclusive", "--max-seconds", "20", "--",
            sys.executable, "-I", str(child))
        changed = state()
        print("After the supervised edit", changed)
        require(changed == (False, []), "The fixture did not exercise both changes")
        history = json.loads(cli("preview", "--json"))
        checkpoint = str(next(cp["id"] for cp in history if cp["label"] == "session_start"))
        print(cli("preview", checkpoint))
        require(state() == changed, "Preview changed the workspace")
        print(cli("rewind", checkpoint))
        require(state() == baseline, "Missing database row or receipt")
        require(receipt.read_bytes() == b"Invoice 17: 4200 cents", "Receipt content changed")
        print("Verified restored receipt and invoice", state())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    run(parser.parse_args().binary.resolve(strict=True))
