"""Boot the packaged Tauri WebView and check its status-to-timeline IPC round trip."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def check(binary):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="ag-ui-") as folder, socket.socket(socket.AF_UNIX) as server:
        endpoint = str(Path(folder) / "socket")
        server.bind(endpoint)
        server.listen()
        server.settimeout(45)
        env = dict(os.environ, AGENTGUARD_HOME=folder)
        session = dict(id="desktop-test", agent="python", workspace=folder,
                       started_at=1, ended_at=2, status="exited")
        with subprocess.Popen([binary, "--mode=mission-control", "--endpoint", endpoint],
                              stdin=subprocess.DEVNULL, env=env) as app:
            try:
                exchanges = [
                    (dict(op="status"), dict(status="status", active_sessions=0, sessions=[session],
                                              pending=[], security_events=[])),
                    (dict(op="get_timeline", session_id=session["id"]), dict(status="timeline", timeline=None)),
                ]
                for expected, reply in exchanges:
                    with server.accept()[0] as client:
                        client.settimeout(10)
                        with client.makefile("rb") as stream:
                            if json.loads(stream.readline(4096)) != expected:
                                raise RuntimeError(f"Expected {expected}")
                        client.sendall(json.dumps(reply).encode() + b"\n")
                print("Native WebView selected the session returned by the test IPC server")
            finally:
                if app.poll() is None:
                    app.terminate()
                    try:
                        app.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        app.kill()


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
